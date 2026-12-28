use crate::commands::AppState;
use crate::models::audit_log::AppSettings;
use tauri::{AppHandle, Manager, State};

#[cfg(windows)]
const STARTUP_RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const STARTUP_VALUE_NAME: &str = "BakwanSEC";

#[tauri::command]
pub fn get_auto_startup() -> Result<bool, String> {
    #[cfg(windows)]
    {
        use crate::collectors::winreg_util::{open_key, read_string};
        use windows::Win32::System::Registry::HKEY_CURRENT_USER;

        let enabled = open_key(HKEY_CURRENT_USER, STARTUP_RUN_KEY)
            .and_then(|k| read_string(k.0, STARTUP_VALUE_NAME))
            .is_some_and(|v| !v.trim().is_empty());
        Ok(enabled)
    }
    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

#[cfg(windows)]
fn format_startup_command(exe: &std::path::Path) -> String {
    format!("\"{}\" --minimized", exe.display())
}

#[tauri::command]
pub fn set_auto_startup(enabled: bool) -> Result<bool, String> {
    #[cfg(windows)]
    {
        use crate::collectors::winreg_util::{delete_value, write_string};
        use windows::Win32::System::Registry::HKEY_CURRENT_USER;

        if enabled {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let cmd = format_startup_command(&exe);
            write_string(HKEY_CURRENT_USER, STARTUP_RUN_KEY, STARTUP_VALUE_NAME, &cmd)?;
        } else {
            delete_value(HKEY_CURRENT_USER, STARTUP_RUN_KEY, STARTUP_VALUE_NAME)?;
        }
        Ok(enabled)
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err("Auto startup is only supported on Windows".to_string())
    }
}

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
        use crate::os::windows::single_instance::{acquire, SingleInstanceState};

        if let Some(si) = app.try_state::<SingleInstanceState>() {
            if let Ok(mut guard) = si.0.lock() {
                guard.take();
            }
        }

        let res = tauri::async_runtime::spawn_blocking(crate::os::windows::elevation::relaunch_as_admin)
            .await
            .map_err(|e| e.to_string())?;

        if let Err(err) = res {
            if let Some(si) = app.try_state::<SingleInstanceState>() {
                if let Ok(mut guard) = si.0.lock() {
                    if guard.is_none() {
                        if let Ok(Some(new_guard)) = acquire(false) {
                            new_guard.spawn_activation_listener(app.clone());
                            *guard = Some(new_guard);
                        }
                    }
                }
            }
            return Err(err);
        }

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

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn startup_command_quotes_exe_and_passes_minimized_flag() {
        let cmd = format_startup_command(std::path::Path::new(r"C:\Program Files\BakwanSEC\bakwansec.exe"));
        assert_eq!(cmd, r#""C:\Program Files\BakwanSEC\bakwansec.exe" --minimized"#);
    }
}
