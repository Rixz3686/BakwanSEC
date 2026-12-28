use crate::db::Database;
use crate::models::audit_log::{AuditAction, NewAuditLog};
use crate::models::permission::{
    AppPermission, AppType, NewAppPermission, PermissionStatus, RegistryHive,
};
use crate::os::{extract_drive_letter, PermissionProvider, RawConsentEntry};
use chrono::Utc;
use rayon::prelude::*;
use std::collections::HashMap;

fn raw_value_to_status(value: Option<&str>) -> PermissionStatus {
    match value {
        Some(v) if v.eq_ignore_ascii_case("Allow") => PermissionStatus::Allow,
        _ => PermissionStatus::Deny,
    }
}

pub fn evaluate_entry_status(
    entry: &RawConsentEntry,
    provider: &dyn PermissionProvider,
    ignore_unmounted_drives: bool,
) -> PermissionStatus {
    let base_status = raw_value_to_status(entry.value.as_deref());
    match entry.app_type {
        AppType::Win32 => {
            if let Some(drive) = extract_drive_letter(&entry.app_identifier) {
                if !provider.is_drive_mounted(drive) && ignore_unmounted_drives {
                    return base_status;
                }
            }
            if provider.file_exists(&entry.app_identifier) {
                base_status
            } else {
                PermissionStatus::Orphaned
            }
        }
        AppType::Uwp => match provider.is_uwp_package_installed(&entry.app_identifier) {
            Ok(true) => base_status,
            Ok(false) => PermissionStatus::Orphaned,
            Err(_) => base_status,
        },
        AppType::Unknown => base_status,
    }
}

pub fn run_audit_scan(
    db: &Database,
    provider: &dyn PermissionProvider,
) -> Result<Vec<AppPermission>, String> {
    let settings = db.get_all_settings().map_err(|e| e.to_string())?;
    let previous: HashMap<(String, String, RegistryHive), PermissionStatus> = db
        .list_permissions()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|p| ((p.app_identifier, p.capability, p.registry_hive), p.current_status))
        .collect();

    let entries = provider.list_consent_entries().map_err(|e| e.to_string())?;
    let now = Utc::now().to_rfc3339();

    let batch: Vec<(NewAppPermission, Option<NewAuditLog>)> = entries
        .into_par_iter()
        .map(|entry| {
            let status = evaluate_entry_status(&entry, provider, settings.ignore_unmounted_drives);
            let prev_status = previous.get(&(
                entry.app_identifier.clone(),
                entry.capability.clone(),
                entry.registry_hive,
            ));

            let audit = if status == PermissionStatus::Orphaned
                && prev_status != Some(&PermissionStatus::Orphaned)
            {
                Some(NewAuditLog {
                    app_identifier: entry.app_identifier.clone(),
                    display_name: entry.display_name.clone(),
                    capability: entry.capability.clone(),
                    action: AuditAction::OrphanDetected,
                    details: Some("executable or package no longer present".to_string()),
                    created_at: now.clone(),
                })
            } else {
                None
            };

            let perm = NewAppPermission {
                app_identifier: entry.app_identifier,
                registry_key_name: entry.registry_key_name,
                display_name: entry.display_name,
                app_type: entry.app_type,
                registry_hive: entry.registry_hive,
                capability: entry.capability,
                current_status: status,
                is_trusted: false,
                last_checked_at: now.clone(),
            };
            (perm, audit)
        })
        .collect();

    db.sync_audit_batch(&batch).map_err(|e| e.to_string())?;

    db.list_permissions().map_err(|e| e.to_string())
}

pub fn clean_orphan(
    db: &Database,
    provider: &dyn PermissionProvider,
    permission_id: i64,
) -> Result<(), String> {
    let perm = db
        .get_permission_by_id(permission_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("permission {permission_id} not found"))?;

    provider
        .delete_permission_key(
            &perm.capability,
            perm.app_type,
            perm.registry_hive,
            &perm.registry_key_name,
        )
        .map_err(|e| e.to_string())?;

    db.delete_permission(permission_id)
        .map_err(|e| e.to_string())?;

    db.insert_audit_log(&NewAuditLog {
        app_identifier: perm.app_identifier,
        display_name: perm.display_name,
        capability: perm.capability,
        action: AuditAction::OrphanCleaned,
        details: Some(format!("deleted registry key {}", perm.registry_key_name)),
        created_at: Utc::now().to_rfc3339(),
    })
    .map_err(|e| e.to_string())?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::permission::RegistryHive;
    use crate::os::OsError;
    use std::collections::HashSet;

    struct MockProvider {
        mounted_drives: HashSet<char>,
        existing_files: HashSet<String>,
        entries: Vec<RawConsentEntry>,
    }

    impl PermissionProvider for MockProvider {
        fn list_consent_entries(&self) -> Result<Vec<RawConsentEntry>, OsError> {
            Ok(self.entries.clone())
        }
        fn revoke_permission(&self, _: &str, _: AppType, _: RegistryHive, _: &str) -> Result<(), OsError> {
            Ok(())
        }
        fn delete_permission_key(&self, _: &str, _: AppType, _: RegistryHive, _: &str) -> Result<(), OsError> {
            Ok(())
        }
        fn is_uwp_package_installed(&self, _: &str) -> Result<bool, OsError> {
            Ok(true)
        }
        fn is_drive_mounted(&self, drive_letter: char) -> bool {
            self.mounted_drives.contains(&drive_letter.to_ascii_uppercase())
        }
        fn file_exists(&self, path: &str) -> bool {
            self.existing_files.contains(path)
        }
    }

    fn win32_entry(path: &str) -> RawConsentEntry {
        RawConsentEntry {
            app_identifier: path.to_string(),
            registry_key_name: path.replace('\\', "#"),
            display_name: "app.exe".to_string(),
            app_type: AppType::Win32,
            registry_hive: RegistryHive::Hkcu,
            capability: "microphone".to_string(),
            value: Some("Allow".to_string()),
        }
    }

    #[test]
    fn orphan_detector_handles_mounted_and_unmounted_drives() {
        let provider = MockProvider {
            mounted_drives: HashSet::from(['C']),
            existing_files: HashSet::new(),
            entries: Vec::new(),
        };

        let mounted_missing = win32_entry(r"C:\Missing\app.exe");
        assert_eq!(
            evaluate_entry_status(&mounted_missing, &provider, true),
            PermissionStatus::Orphaned
        );

        let unmounted_z = win32_entry(r"Z:\Portable\app.exe");
        assert_eq!(
            evaluate_entry_status(&unmounted_z, &provider, true),
            PermissionStatus::Allow
        );
        assert_eq!(
            evaluate_entry_status(&unmounted_z, &provider, false),
            PermissionStatus::Orphaned
        );
    }
}
