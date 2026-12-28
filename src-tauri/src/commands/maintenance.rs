use crate::collectors::cleaner::{
    self, DeepCleanOverview, DeepCleanRunReport, ProjectCacheEntry,
};
use crate::collectors::debloat::{self, DebloatRunResult, DebloatSnapshot};
use crate::collectors::memory::{
    self, MemoryAutoConfig, MemoryCleanReport, MemorySnapshot,
};
use crate::commands::AppState;
use crate::models::audit_log::{AuditAction, NewAuditLog};
use crate::os::windows::elevation::is_elevated;
use chrono::Utc;
use std::path::PathBuf;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager, State};

fn debloat_backup_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| e.to_string())?
        .join("debloat_backups");
    Ok(dir)
}

#[tauri::command]
pub async fn get_deep_clean_overview(estimate_sizes: Option<bool>) -> Result<DeepCleanOverview, String> {
    let admin = is_elevated();
    let estimate = estimate_sizes.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || cleaner::get_deep_clean_overview(admin, estimate))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn scan_project_caches(roots: Vec<String>) -> Result<Vec<ProjectCacheEntry>, String> {
    tauri::async_runtime::spawn_blocking(move || cleaner::scan_project_caches(&roots))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn auto_detect_project_caches() -> Result<Vec<ProjectCacheEntry>, String> {
    tauri::async_runtime::spawn_blocking(cleaner::auto_detect_project_caches)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn run_deep_clean_tasks(
    app: AppHandle,
    state: State<'_, AppState>,
    task_ids: Vec<String>,
    project_cache_paths: Vec<String>,
) -> Result<DeepCleanRunReport, String> {
    let admin = is_elevated();
    let ids_clone = task_ids.clone();
    let cache_clone = project_cache_paths.clone();
    let app_handle = app.clone();
    let report = tauri::async_runtime::spawn_blocking(move || {
        cleaner::run_deep_clean_tasks_with_progress(&ids_clone, &cache_clone, admin, |ev| {
            let _ = app_handle.emit("deep-clean-progress", &ev);
        })
    })
    .await
    .map_err(|e| e.to_string())?;

    let freed_mb = report.total_freed_bytes as f64 / (1024.0 * 1024.0);
    let _ = state.db.insert_audit_log(&NewAuditLog {
        app_identifier: "bakwansec.deep_clean".to_string(),
        display_name: "Deep Clean".to_string(),
        capability: "maintenance".to_string(),
        action: AuditAction::DeepCleanRun,
        details: Some(format!(
            "tasks={}, project_caches={}, freed={:.2} MB",
            task_ids.len(),
            project_cache_paths.len(),
            freed_mb
        )),
        created_at: Utc::now().to_rfc3339(),
    });

    Ok(report)
}

#[tauri::command]
pub async fn get_debloat_snapshot(app: AppHandle) -> Result<DebloatSnapshot, String> {
    let dir = debloat_backup_dir(&app)?;
    let admin = is_elevated();
    tauri::async_runtime::spawn_blocking(move || debloat::get_debloat_snapshot(&dir, admin))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn apply_debloat_tweaks(
    app: AppHandle,
    state: State<'_, AppState>,
    tweak_ids: Vec<String>,
    dry_run: bool,
) -> Result<DebloatRunResult, String> {
    let dir = debloat_backup_dir(&app)?;
    let admin = is_elevated();
    let ids_clone = tweak_ids.clone();
    let res = tauri::async_runtime::spawn_blocking(move || {
        debloat::apply_debloat_tweaks(&dir, &ids_clone, dry_run, admin)
    })
    .await
    .map_err(|e| e.to_string())??;

    if !dry_run {
        let _ = state.db.insert_audit_log(&NewAuditLog {
            app_identifier: "bakwansec.win_debloat".to_string(),
            display_name: "Win Debloat".to_string(),
            capability: "maintenance".to_string(),
            action: AuditAction::DebloatApplied,
            details: Some(format!(
                "applied={}, warnings={}, backup={}",
                res.applied_count,
                res.warning_count,
                res.backup_file.as_deref().unwrap_or("none")
            )),
            created_at: Utc::now().to_rfc3339(),
        });
    }

    Ok(res)
}

#[tauri::command]
pub async fn revert_last_debloat_backup(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<DebloatRunResult, String> {
    let dir = debloat_backup_dir(&app)?;
    let res = tauri::async_runtime::spawn_blocking(move || {
        debloat::revert_last_debloat_backup(&dir)
    })
    .await
    .map_err(|e| e.to_string())??;

    let _ = state.db.insert_audit_log(&NewAuditLog {
        app_identifier: "bakwansec.win_debloat".to_string(),
        display_name: "Win Debloat".to_string(),
        capability: "maintenance".to_string(),
        action: AuditAction::DebloatReverted,
        details: Some(format!(
            "reverted={}, warnings={}, backup={}",
            res.applied_count,
            res.warning_count,
            res.backup_file.as_deref().unwrap_or("none")
        )),
        created_at: Utc::now().to_rfc3339(),
    });

    Ok(res)
}

#[tauri::command]
pub async fn get_memory_snapshot(state: State<'_, AppState>) -> Result<MemorySnapshot, String> {
    let db = Arc::clone(&state.db);
    let admin = is_elevated();
    tauri::async_runtime::spawn_blocking(move || memory::get_memory_snapshot(db.as_ref(), admin))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn run_memory_clean(
    app: AppHandle,
    state: State<'_, AppState>,
    area_ids: Vec<String>,
) -> Result<MemoryCleanReport, String> {
    let admin = is_elevated();
    let ids_clone = area_ids.clone();
    let report = tauri::async_runtime::spawn_blocking(move || memory::clean_memory(&ids_clone, admin))
        .await
        .map_err(|e| e.to_string())?;

    let freed_mb = report.freed_bytes as f64 / (1024.0 * 1024.0);
    let _ = state.db.insert_audit_log(&NewAuditLog {
        app_identifier: "bakwansec.mem_reduct".to_string(),
        display_name: "Memory Killer".to_string(),
        capability: "maintenance".to_string(),
        action: AuditAction::MemoryCleaned,
        details: Some(format!(
            "areas={}, freed={:.1} MB ({}% -> {}%)",
            area_ids.len(),
            freed_mb,
            report.before_percent,
            report.after_percent
        )),
        created_at: Utc::now().to_rfc3339(),
    });

    let _ = app.emit("memory-cleaned", &report);
    Ok(report)
}

#[tauri::command]
pub async fn update_memory_auto_config(
    state: State<'_, AppState>,
    config: MemoryAutoConfig,
) -> Result<MemoryAutoConfig, String> {
    let db = Arc::clone(&state.db);
    tauri::async_runtime::spawn_blocking(move || memory::save_auto_config(db.as_ref(), &config))
        .await
        .map_err(|e| e.to_string())?
}
