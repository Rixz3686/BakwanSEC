pub mod collectors;
pub mod commands;
pub mod db;
pub mod engine;
pub mod models;
pub mod os;
pub mod tray;

use commands::AppState;
use db::Database;
use engine::orphan::run_audit_scan;
use engine::scheduler::{spawn_memory_monitor, spawn_scheduler};
use engine::watcher::spawn_registry_watcher;
use os::{PermissionProvider, ProcessMonitor};
use std::sync::{Arc, Mutex};
use tauri::{Emitter, Manager};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(windows)]
    let single_instance_guard = {
        let is_elevated_relaunch = std::env::args().any(|a| a == "--elevated-relaunch");
        match os::windows::single_instance::acquire(is_elevated_relaunch) {
            Ok(Some(guard)) => Some(guard),
            Ok(None) => return,
            Err(_) => None,
        }
    };

    #[cfg(windows)]
    let single_instance_cell = Arc::new(Mutex::new(single_instance_guard));

    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .setup(move |app| {
            #[cfg(windows)]
            {
                if let Ok(guard_opt) = single_instance_cell.lock() {
                    if let Some(guard) = guard_opt.as_ref() {
                        guard.spawn_activation_listener(app.handle().clone());
                    }
                }
                app.manage(os::windows::single_instance::SingleInstanceState(
                    Arc::clone(&single_instance_cell),
                ));
            }
            let data_dir = app
                .path()
                .app_data_dir()
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            let db = Arc::new(
                Database::open(&data_dir.join("bakwansec.db"))
                    .map_err(|e| std::io::Error::other(e.to_string()))?,
            );

            #[cfg(windows)]
            let provider: Arc<dyn PermissionProvider> =
                Arc::new(os::windows::WindowsPermissionProvider);
            #[cfg(windows)]
            let processes: Arc<dyn ProcessMonitor> =
                Arc::new(os::windows::process::WindowsProcessMonitor::new());

            app.manage(AppState {
                db: Arc::clone(&db),
                provider: Arc::clone(&provider),
                processes: Arc::clone(&processes),
            });

            let init_db = Arc::clone(&db);
            let init_provider = Arc::clone(&provider);
            let init_handle = app.handle().clone();
            tauri::async_runtime::spawn_blocking(move || {
                if run_audit_scan(init_db.as_ref(), init_provider.as_ref()).is_ok() {
                    let _ = init_handle.emit("permissions-updated", ());
                }
                if init_handle.get_webview_window("main").is_none() {
                    tray::trim_idle_memory(&init_handle);
                }
            });

            let start_minimized = std::env::args().any(|a| a == "--minimized");
            tray::setup_tray(app.handle())?;
            if !start_minimized {
                tray::open_or_recreate_main_window(app.handle())?;
            }
            spawn_scheduler(
                app.handle().clone(),
                Arc::clone(&db),
                Arc::clone(&provider),
                processes,
            );
            spawn_memory_monitor(app.handle().clone(), Arc::clone(&db));
            spawn_registry_watcher(app.handle().clone(), db, provider);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::audit::scan_permissions,
            commands::audit::list_permissions,
            commands::audit::revoke_permission_now,
            commands::audit::clean_orphan_permission,
            commands::audit::set_permission_trusted,
            commands::audit::list_audit_logs,
            commands::leases::create_ttl_lease,
            commands::leases::create_on_exit_lease,
            commands::leases::list_active_leases,
            commands::leases::cancel_lease,
            commands::settings::get_settings,
            commands::settings::update_settings,
            commands::settings::get_elevation_status,
            commands::settings::relaunch_as_admin,
            commands::settings::get_auto_startup,
            commands::settings::set_auto_startup,
            commands::security::get_security_overview,
            commands::security::scan_security_posture,
            commands::security::list_security_checks,
            commands::security::get_system_inventory,
            commands::security::list_applications,
            commands::security::list_processes,
            commands::security::terminate_process,
            commands::security::get_network_monitor_snapshot,
            commands::security::list_persistence_items,
            commands::security::get_firewall_snapshot,
            commands::security::set_firewall_rule_enabled,
            commands::security::delete_firewall_rule,
            commands::security::list_ai_tools,
            commands::security::list_incidents,
            commands::security::update_incident_status,
            commands::security::export_security_report,
            commands::security::list_managed_firewall_rules,
            commands::security::apply_managed_firewall_rule,
            commands::security::rollback_managed_firewall_rule,
            commands::security::verify_file_signature,
            commands::security::toggle_startup_item,
            commands::security::delete_startup_item,
            commands::security::add_startup_item,
            commands::security::open_item_location,
            commands::security::run_defender_quick_scan,
            commands::security::update_defender_signatures,
            commands::security::open_windows_security,
            commands::security::open_security_uri,
            commands::maintenance::get_deep_clean_overview,
            commands::maintenance::scan_project_caches,
            commands::maintenance::auto_detect_project_caches,
            commands::maintenance::run_deep_clean_tasks,
            commands::maintenance::get_debloat_snapshot,
            commands::maintenance::apply_debloat_tweaks,
            commands::maintenance::revert_last_debloat_backup,
            commands::maintenance::get_memory_snapshot,
            commands::maintenance::run_memory_clean,
            commands::maintenance::update_memory_auto_config,
            commands::maintenance::get_network_tools_snapshot,
            commands::maintenance::set_adapter_dns,
            commands::maintenance::reset_adapter_dns,
            commands::maintenance::run_network_action,
            commands::maintenance::toggle_network_tweak,
            commands::maintenance::list_windows_services,
            commands::maintenance::control_windows_service,
            commands::maintenance::set_service_startup_type,
            commands::maintenance::list_windows_policies,
            commands::maintenance::remove_windows_policies,
            commands::maintenance::run_repair_step,
            commands::maintenance::launch_diagnostic_tool,
            commands::maintenance::get_device_details,
            commands::maintenance::get_live_system_metrics,
            commands::maintenance::pick_folder_dialog,
            commands::maintenance::export_drivers_backup,
            commands::maintenance::list_system_tweaks,
            commands::maintenance::set_system_tweak,
            commands::maintenance::open_network_settings,
            commands::maintenance::cancel_repair_operation,
            commands::maintenance::get_optimize_controls,
            commands::maintenance::set_active_power_plan,
            commands::maintenance::add_ultimate_power_plan,
            commands::maintenance::create_custom_power_plan,
            commands::maintenance::set_windows_update_mode,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|_app_handle, event| {
            if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
                if code.is_none() {
                    api.prevent_exit();
                }
            }
        });
}
