use crate::commands::AppState;
use crate::models::audit_log::AppSettings;
use tauri::{AppHandle, Manager, State};

#[tauri::command]
pub fn get_elevation_status() -> bool {
    #[cfg(windows)]
    {
        crate::os::windows::elevation::is_elevated()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[tauri::command]
pub async fn relaunch_as_admin(app: AppHandle) -> Result<(), String> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(crate::os::windows::elevation::relaunch_as_admin)
            .await
            .map_err(|e| e.to_string())??;
        if let Some(win) = app.get_webview_window("main") {
            let _ = win.close();
        }
        #[cfg(debug_assertions)]
        {
            // Keep debug process alive so `tauri dev` does not tear down the Vite server needed by the elevated instance.
            let _ = app.remove_tray_by_id("main-tray");
        }
        #[cfg(not(debug_assertions))]
        app.exit(0);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Err("Administrator elevation is only supported on Windows".to_string())
    }
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    state.db.get_all_settings().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn update_settings(state: State<'_, AppState>, settings: AppSettings) -> Result<(), String> {
    if settings.default_ttl_minutes == 0 || settings.orphan_scan_interval_hours == 0 {
        return Err("timer intervals must be greater than 0".to_string());
    }
    state
        .db
        .set_setting(
            "default_ttl_minutes",
            &settings.default_ttl_minutes.to_string(),
        )
        .map_err(|e| e.to_string())?;
    state
        .db
        .set_setting(
            "notify_on_new_grant",
            &settings.notify_on_new_grant.to_string(),
        )
        .map_err(|e| e.to_string())?;
    state
        .db
        .set_setting(
            "ignore_unmounted_drives",
            &settings.ignore_unmounted_drives.to_string(),
        )
        .map_err(|e| e.to_string())?;
    state
        .db
        .set_setting(
            "orphan_scan_interval_hours",
            &settings.orphan_scan_interval_hours.to_string(),
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}
