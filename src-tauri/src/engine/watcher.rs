use crate::db::Database;
use crate::engine::orphan::run_audit_scan;
use crate::models::audit_log::{AuditAction, NewAuditLog};
use crate::models::permission::{AppPermission, PermissionStatus, RegistryHive};
use crate::os::PermissionProvider;
use chrono::Utc;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter};
use tauri_plugin_notification::NotificationExt;

pub fn detect_new_grants(
    previous: &[AppPermission],
    current: &[AppPermission],
) -> Vec<AppPermission> {
    let prev_map: HashMap<(&str, &str, RegistryHive), PermissionStatus> = previous
        .iter()
        .map(|p| {
            (
                (p.app_identifier.as_str(), p.capability.as_str(), p.registry_hive),
                p.current_status,
            )
        })
        .collect();

    current
        .iter()
        .filter(|p| {
            !p.is_trusted
                && p.current_status == PermissionStatus::Allow
                && prev_map.get(&(p.app_identifier.as_str(), p.capability.as_str(), p.registry_hive))
                    != Some(&PermissionStatus::Allow)
        })
        .cloned()
        .collect()
}

pub fn spawn_registry_watcher(
    app_handle: AppHandle,
    db: Arc<Database>,
    provider: Arc<dyn PermissionProvider>,
) {
    #[cfg(windows)]
    std::thread::spawn(move || loop {
        if crate::os::windows::registry::wait_for_consent_store_change().is_err() {
            std::thread::sleep(Duration::from_secs(5));
            continue;
        }

        let previous = db.list_permissions().unwrap_or_default();
        let Ok(current) = run_audit_scan(db.as_ref(), provider.as_ref()) else {
            continue;
        };

        let grants = detect_new_grants(&previous, &current);
        let notify_enabled = db
            .get_all_settings()
            .map(|s| s.notify_on_new_grant)
            .unwrap_or(true);
        let now = Utc::now().to_rfc3339();

        for grant in grants {
            let _ = db.insert_audit_log(&NewAuditLog {
                app_identifier: grant.app_identifier.clone(),
                display_name: grant.display_name.clone(),
                capability: grant.capability.clone(),
                action: AuditAction::GrantDetected,
                details: Some("new permission grant detected in ConsentStore".to_string()),
                created_at: now.clone(),
            });
            if notify_enabled {
                let _ = app_handle
                    .notification()
                    .builder()
                    .title("BakwanSEC: Permission Granted")
                    .body(format!(
                        "{} now has {} access",
                        grant.display_name, grant.capability
                    ))
                    .show();
            }
        }

        let _ = app_handle.emit("permissions-updated", ());
    });

    #[cfg(not(windows))]
    {
        let _ = (app_handle, db, provider);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::permission::{AppType, RegistryHive};

    fn make_perm(id: &str, status: PermissionStatus, trusted: bool) -> AppPermission {
        AppPermission {
            id: 1,
            app_identifier: id.to_string(),
            registry_key_name: id.to_string(),
            display_name: "App".to_string(),
            app_type: AppType::Win32,
            registry_hive: RegistryHive::Hkcu,
            capability: "microphone".to_string(),
            current_status: status,
            is_trusted: trusted,
            last_checked_at: "2026-12-27T10:00:00Z".to_string(),
        }
    }

    #[test]
    fn watcher_detects_untrusted_grants_and_ignores_trusted() {
        let prev = vec![
            make_perm("untrusted.exe", PermissionStatus::Deny, false),
            make_perm("trusted.exe", PermissionStatus::Deny, true),
        ];
        let curr = vec![
            make_perm("untrusted.exe", PermissionStatus::Allow, false),
            make_perm("trusted.exe", PermissionStatus::Allow, true),
        ];
        let detected = detect_new_grants(&prev, &curr);
        assert_eq!(detected.len(), 1);
        assert_eq!(detected[0].app_identifier, "untrusted.exe");
    }
}
