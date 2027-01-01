use crate::collectors::memory::{
    self, collect_tray_memory_stats, format_tray_tooltip,
};
use crate::commands::AppState;
use crate::engine::orphan::run_audit_scan;
use crate::models::audit_log::{AuditAction, NewAuditLog};
use crate::os::windows::elevation::is_elevated;
use chrono::Utc;
use std::sync::Arc;
use std::time::Duration;
use sysinfo::Disks;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

const TRAY_ID: &str = "main-tray";

fn collect_disk_summaries(disks: &Disks) -> Vec<(String, f64, u64)> {
    disks
        .list()
        .iter()
        .filter(|d| d.total_space() > 0)
        .map(|d| {
            let total = d.total_space();
            let avail = d.available_space();
            let used = total.saturating_sub(avail);
            let used_pct = (used as f64 / total as f64) * 100.0;
            let free_gb = avail / (1024 * 1024 * 1024);
            (d.mount_point().to_string_lossy().into_owned(), used_pct, free_gb)
        })
        .collect()
}

fn build_tooltip_with_disks(disks: &Disks) -> String {
    let mem = collect_tray_memory_stats();
    let disk_list = collect_disk_summaries(disks);
    format_tray_tooltip(&mem, &disk_list)
}

pub fn trim_current_process_working_set() {
    #[cfg(windows)]
    unsafe {
        use windows::Win32::System::ProcessStatus::EmptyWorkingSet;
        use windows::Win32::System::Threading::GetCurrentProcess;
        let _ = EmptyWorkingSet(GetCurrentProcess());
    }
}

pub fn trim_idle_memory(app: &AppHandle) {
    crate::collectors::processes::reset_process_cache();
    crate::collectors::network::reset_network_cache();
    crate::collectors::device::reset_device_cache();
    if let Some(state) = app.try_state::<AppState>() {
        let _ = state.db.shrink_memory();
    }
    trim_current_process_working_set();
}

pub fn open_or_recreate_main_window(app: &AppHandle) -> tauri::Result<()> {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
        return Ok(());
    }
    if let Some(cfg) = app.config().app.windows.first() {
        let role = if is_elevated() { "admin" } else { "user" };
        let suffix = if cfg!(debug_assertions) { "-dev" } else { "" };
        let webview_dir = app
            .path()
            .app_data_dir()?
            .join(format!("webview-{role}{suffix}"));
        let win = tauri::WebviewWindowBuilder::from_config(app, cfg)?
            .data_directory(webview_dir)
            .build()?;
        let app_handle = app.clone();
        let win_clone = win.clone();
        win.on_window_event(move |event| {
            let should_trim = match event {
                tauri::WindowEvent::Destroyed => true,
                tauri::WindowEvent::Resized(_) => win_clone.is_minimized().unwrap_or(false),
                _ => false,
            };
            if should_trim {
                let handle = app_handle.clone();
                tauri::async_runtime::spawn_blocking(move || {
                    trim_idle_memory(&handle);
                });
            }
        });
        let _ = win.show();
        let _ = win.set_focus();
    }
    Ok(())
}

pub fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let open_item = MenuItem::with_id(app, "open", "Open BakwanSEC", true, None::<&str>)?;
    let clean_mem_item =
        MenuItem::with_id(app, "clean_memory", "Clean Memory Now", true, None::<&str>)?;
    let scan_item = MenuItem::with_id(app, "scan", "Scan Now", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open_item, &clean_mem_item, &scan_item, &quit_item])?;

    let shared_disks: Arc<std::sync::Mutex<Option<Disks>>> =
        Arc::new(std::sync::Mutex::new(None));
    let clean_disks = Arc::clone(&shared_disks);

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("BakwanSEC")
        .on_menu_event(move |app, event| match event.id.as_ref() {
            "open" => {
                let _ = open_or_recreate_main_window(app);
            }
            "clean_memory" => {
                let handle = app.clone();
                let state = app.state::<AppState>();
                let db = Arc::clone(&state.db);
                let disks_ref = Arc::clone(&clean_disks);
                tauri::async_runtime::spawn_blocking(move || {
                    let cfg = memory::load_auto_config(db.as_ref());
                    let report = memory::clean_memory(&cfg.areas, is_elevated());
                    let freed_mb = report.freed_bytes as f64 / (1024.0 * 1024.0);
                    let _ = db.insert_audit_log(&NewAuditLog {
                        app_identifier: "bakwansec.mem_reduct".to_string(),
                        display_name: "Memory Killer (Tray)".to_string(),
                        capability: "maintenance".to_string(),
                        action: AuditAction::MemoryCleaned,
                        details: Some(format!(
                            "tray clean, freed={:.1} MB ({}% -> {}%)",
                            freed_mb, report.before_percent, report.after_percent
                        )),
                        created_at: Utc::now().to_rfc3339(),
                    });
                    let _ = handle.emit("memory-cleaned", &report);
                    if let Some(tray) = handle.tray_by_id(TRAY_ID) {
                        if let Ok(mut guard) = disks_ref.lock() {
                            let disks = guard.get_or_insert_with(Disks::new_with_refreshed_list);
                            disks.refresh(true);
                            let tip = build_tooltip_with_disks(disks);
                            let _ = tray.set_tooltip(Some(&tip));
                        }
                    }
                });
            }
            "scan" => {
                let handle = app.clone();
                let state = app.state::<AppState>();
                let db = Arc::clone(&state.db);
                let provider = Arc::clone(&state.provider);
                tauri::async_runtime::spawn_blocking(move || {
                    if run_audit_scan(db.as_ref(), provider.as_ref()).is_ok() {
                        let _ = handle.emit("permissions-updated", ());
                    }
                });
            }
            "quit" => {
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app = tray.app_handle();
                let _ = open_or_recreate_main_window(app);
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    builder.build(app)?;

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3));
        let mut tick_count: u32 = 0;

        loop {
            interval.tick().await;
            let refresh_disks = tick_count > 0 && tick_count.is_multiple_of(5);
            tick_count = tick_count.wrapping_add(1);
            let disks_ref = Arc::clone(&shared_disks);
            let tip = tauri::async_runtime::spawn_blocking(move || {
                let Ok(mut guard) = disks_ref.lock() else {
                    return None;
                };
                let disks = guard.get_or_insert_with(Disks::new_with_refreshed_list);
                if refresh_disks {
                    disks.refresh(true);
                }
                Some(build_tooltip_with_disks(disks))
            })
            .await
            .ok()
            .flatten();

            if let (Some(tip), Some(tray)) = (tip, app_handle.tray_by_id(TRAY_ID)) {
                let _ = tray.set_tooltip(Some(&tip));
            }
        }
    });

    Ok(())
}