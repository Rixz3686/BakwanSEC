use crate::collectors::memory;
use crate::db::Database;
use crate::models::audit_log::{AuditAction, NewAuditLog};
use crate::models::lease::{LeaseStatus, RevokeMode};
use crate::models::permission::PermissionStatus;
use crate::os::windows::elevation::is_elevated;
use crate::os::{PermissionProvider, ProcessMonitor};
use chrono::{DateTime, Utc};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

pub fn tick_leases(
    db: &Database,
    provider: &dyn PermissionProvider,
    processes: &dyn ProcessMonitor,
    now: DateTime<Utc>,
) -> usize {
    let Ok(leases) = db.list_active_leases() else {
        return 0;
    };

    let mut changed = 0usize;
    let now_str = now.to_rfc3339();

    for lease in leases {
        let (should_revoke, action) = match lease.revoke_mode {
            RevokeMode::Ttl => {
                let expired = lease
                    .expires_at
                    .as_deref()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.with_timezone(&Utc) <= now)
                    .unwrap_or(false);
                (expired, AuditAction::AutoRevokedTtl)
            }
            RevokeMode::OnExit => {
                let pid_alive = lease
                    .target_pid
                    .map(|pid| processes.is_pid_running(pid))
                    .unwrap_or(false);
                let name_alive = lease
                    .process_name
                    .as_deref()
                    .map(|name| processes.is_process_name_running(name))
                    .unwrap_or(false);
                (!pid_alive && !name_alive, AuditAction::AutoRevokedExit)
            }
        };

        if !should_revoke {
            continue;
        }

        let Ok(Some(perm)) = db.get_permission_by_id(lease.app_permission_id) else {
            let _ = db.update_lease_status(lease.id, LeaseStatus::Failed, Some(&now_str));
            changed += 1;
            continue;
        };

        match provider.revoke_permission(
            &perm.capability,
            perm.app_type,
            perm.registry_hive,
            &perm.registry_key_name,
        ) {
            Ok(()) => {
                let _ = db.update_lease_status(lease.id, LeaseStatus::Revoked, Some(&now_str));
                let _ = db.update_permission_status(perm.id, PermissionStatus::Deny, &now_str);
                let _ = db.insert_audit_log(&NewAuditLog {
                    app_identifier: perm.app_identifier,
                    display_name: perm.display_name,
                    capability: perm.capability,
                    action,
                    details: Some(format!("lease {} auto-revoked", lease.id)),
                    created_at: now_str.clone(),
                });
                changed += 1;
            }
            Err(err) => {
                let _ = db.update_lease_status(lease.id, LeaseStatus::Failed, Some(&now_str));
                let _ = db.insert_audit_log(&NewAuditLog {
                    app_identifier: perm.app_identifier,
                    display_name: perm.display_name,
                    capability: perm.capability,
                    action,
                    details: Some(format!("auto-revoke failed: {err}")),
                    created_at: now_str.clone(),
                });
                changed += 1;
            }
        }
    }

    changed
}

pub fn spawn_scheduler(
    app_handle: AppHandle,
    db: Arc<Database>,
    provider: Arc<dyn PermissionProvider>,
    processes: Arc<dyn ProcessMonitor>,
) {
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            let tick_db = Arc::clone(&db);
            let tick_provider = Arc::clone(&provider);
            let tick_processes = Arc::clone(&processes);
            let changed = tauri::async_runtime::spawn_blocking(move || {
                tick_leases(
                    tick_db.as_ref(),
                    tick_provider.as_ref(),
                    tick_processes.as_ref(),
                    Utc::now(),
                )
            })
            .await
            .unwrap_or(0);
            if changed > 0 {
                let _ = app_handle.emit("permissions-updated", ());
            }
        }
    });
}

pub fn spawn_memory_monitor(app_handle: AppHandle, db: Arc<Database>) {
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15));
        let mut last_clean_at = Instant::now();
        // Skip first immediate tick on startup.
        interval.tick().await;

        loop {
            interval.tick().await;
            let tick_db = Arc::clone(&db);
            let elapsed_secs = last_clean_at.elapsed().as_secs();
            let report = tauri::async_runtime::spawn_blocking(move || {
                let cfg = memory::load_auto_config(tick_db.as_ref());
                if !cfg.enabled || elapsed_secs < 60 {
                    return None;
                }
                let snap = memory::get_memory_snapshot(tick_db.as_ref(), is_elevated());
                let threshold_hit = snap.physical_percent >= cfg.threshold_percent;
                let interval_hit = cfg.interval_minutes > 0
                    && elapsed_secs >= (cfg.interval_minutes as u64) * 60;
                if !threshold_hit && !interval_hit {
                    return None;
                }

                let report = memory::clean_memory(&cfg.areas, snap.is_admin);
                let freed_mb = report.freed_bytes as f64 / (1024.0 * 1024.0);
                let _ = tick_db.insert_audit_log(&NewAuditLog {
                    app_identifier: "bakwansec.mem_reduct".to_string(),
                    display_name: "Memory Killer (Auto)".to_string(),
                    capability: "maintenance".to_string(),
                    action: AuditAction::MemoryCleaned,
                    details: Some(format!(
                        "auto trigger (threshold={}%, ram={}%), freed={:.1} MB",
                        cfg.threshold_percent, snap.physical_percent, freed_mb
                    )),
                    created_at: Utc::now().to_rfc3339(),
                });
                Some(report)
            })
            .await
            .ok()
            .flatten();

            if let Some(r) = report {
                last_clean_at = Instant::now();
                let _ = app_handle.emit("memory-cleaned", &r);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::lease::NewPermissionLease;
    use crate::models::permission::{AppType, NewAppPermission, RegistryHive};
    use crate::os::{OsError, RawConsentEntry};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockProvider {
        fail_revoke: bool,
        revoke_calls: AtomicUsize,
    }

    impl PermissionProvider for MockProvider {
        fn list_consent_entries(&self) -> Result<Vec<RawConsentEntry>, OsError> {
            Ok(Vec::new())
        }
        fn revoke_permission(&self, _: &str, _: AppType, _: RegistryHive, _: &str) -> Result<(), OsError> {
            self.revoke_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_revoke {
                Err(OsError::KeyNotFound("missing".to_string()))
            } else {
                Ok(())
            }
        }
        fn delete_permission_key(&self, _: &str, _: AppType, _: RegistryHive, _: &str) -> Result<(), OsError> {
            Ok(())
        }
        fn is_uwp_package_installed(&self, _: &str) -> Result<bool, OsError> {
            Ok(true)
        }
        fn is_drive_mounted(&self, _: char) -> bool {
            true
        }
        fn file_exists(&self, _: &str) -> bool {
            true
        }
    }

    struct MockProcesses {
        pid_alive: bool,
        name_alive: bool,
    }

    impl ProcessMonitor for MockProcesses {
        fn is_pid_running(&self, _: u32) -> bool {
            self.pid_alive
        }
        fn is_process_name_running(&self, _: &str) -> bool {
            self.name_alive
        }
        fn find_process_by_exe_path(&self, _: &str) -> Option<(u32, String)> {
            None
        }
    }

    fn seed_perm(db: &Database) -> i64 {
        db.upsert_permission(&NewAppPermission {
            app_identifier: r"C:\Apps\browser.exe".to_string(),
            registry_key_name: "C:#Apps#browser.exe".to_string(),
            display_name: "browser.exe".to_string(),
            app_type: AppType::Win32,
            registry_hive: RegistryHive::Hkcu,
            capability: "microphone".to_string(),
            current_status: PermissionStatus::Allow,
            is_trusted: false,
            last_checked_at: "2026-12-27T10:00:00Z".to_string(),
        })
        .expect("seed perm")
    }

    #[test]
    fn ttl_scheduler_revokes_past_and_keeps_future_and_handles_errors() {
        let db = Database::open_in_memory().expect("db");
        let perm_id = seed_perm(&db);
        let now = DateTime::parse_from_rfc3339("2026-12-27T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        db.create_lease(&NewPermissionLease {
            app_permission_id: perm_id,
            revoke_mode: RevokeMode::Ttl,
            expires_at: Some("2026-12-27T11:59:00Z".to_string()),
            target_pid: None,
            process_name: None,
            created_at: "2026-12-27T11:30:00Z".to_string(),
        })
        .expect("past lease");
        db.create_lease(&NewPermissionLease {
            app_permission_id: perm_id,
            revoke_mode: RevokeMode::Ttl,
            expires_at: Some("2026-12-27T12:30:00Z".to_string()),
            target_pid: None,
            process_name: None,
            created_at: "2026-12-27T11:55:00Z".to_string(),
        })
        .expect("future lease");

        let provider = MockProvider {
            fail_revoke: false,
            revoke_calls: AtomicUsize::new(0),
        };
        let procs = MockProcesses {
            pid_alive: false,
            name_alive: false,
        };

        let changed = tick_leases(&db, &provider, &procs, now);
        assert_eq!(changed, 1);
        assert_eq!(provider.revoke_calls.load(Ordering::SeqCst), 1);
        assert_eq!(db.list_active_leases().unwrap().len(), 1);
        let logs = db.list_audit_logs(10).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].action, AuditAction::AutoRevokedTtl);

        // Failing registry revoke must mark lease failed without panicking.
        let failing_provider = MockProvider {
            fail_revoke: true,
            revoke_calls: AtomicUsize::new(0),
        };
        let future_now = DateTime::parse_from_rfc3339("2026-12-27T13:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let failed_changes = tick_leases(&db, &failing_provider, &procs, future_now);
        assert_eq!(failed_changes, 1);
        assert!(db.list_active_leases().unwrap().is_empty());
    }

    #[test]
    fn on_exit_multiprocess_waits_until_all_processes_exit() {
        let db = Database::open_in_memory().expect("db");
        let perm_id = seed_perm(&db);
        let now = Utc::now();

        db.create_lease(&NewPermissionLease {
            app_permission_id: perm_id,
            revoke_mode: RevokeMode::OnExit,
            expires_at: None,
            target_pid: Some(1234),
            process_name: Some("browser.exe".to_string()),
            created_at: now.to_rfc3339(),
        })
        .expect("on_exit lease");

        let provider = MockProvider {
            fail_revoke: false,
            revoke_calls: AtomicUsize::new(0),
        };
        let still_running = MockProcesses {
            pid_alive: false,
            name_alive: true,
        };
        assert_eq!(tick_leases(&db, &provider, &still_running, now), 0);
        assert_eq!(provider.revoke_calls.load(Ordering::SeqCst), 0);
        assert_eq!(db.list_active_leases().unwrap().len(), 1);

        let all_exited = MockProcesses {
            pid_alive: false,
            name_alive: false,
        };
        assert_eq!(tick_leases(&db, &provider, &all_exited, now), 1);
        assert_eq!(provider.revoke_calls.load(Ordering::SeqCst), 1);
        let logs = db.list_audit_logs(10).unwrap();
        assert_eq!(logs[0].action, AuditAction::AutoRevokedExit);
    }
}
