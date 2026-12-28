use crate::collectors::{
    ai_tools, fim, firewall, inventory, network, persistence, posture, processes, signature,
};
use crate::commands::AppState;
use crate::db::Database;
use crate::engine::{reports, rules};
use crate::models::permission::PermissionStatus;
use crate::models::security::{
    AiToolEntry, BaselineStatus, CheckStatus, ExportResult, FileBaseline, FirewallSnapshot,
    Incident, IncidentStatus, InstalledApp, ManagedFirewallRule, NetworkMonitorSnapshot,
    PersistenceItem, ProcessInfo, ReportFormat, SecurityCheck, SecurityOverview,
    SignatureCheckResult, SystemInventory,
};
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager, State};

fn build_security_overview(db: &Database) -> Result<SecurityOverview, String> {
    let mut checks = db.list_security_checks().map_err(|e| e.to_string())?;
    if checks.is_empty() {
        checks = posture::collect_security_posture();
        for check in &checks {
            db.upsert_security_check(check).map_err(|e| e.to_string())?;
        }
        let _ = db.upsert_collector_status("posture", "ok", Some(&format!("{} checks", checks.len())));
    }

    let inv = posture::collect_system_inventory();
    let incidents = db.list_incidents().map_err(|e| e.to_string())?;
    let baselines = db.list_file_baselines().map_err(|e| e.to_string())?;
    let leases = db.list_active_leases().map_err(|e| e.to_string())?;
    let perms = db.list_permissions().map_err(|e| e.to_string())?;
    let collectors = db.list_collector_statuses().map_err(|e| e.to_string())?;

    let mut secure_count = 0;
    let mut warning_count = 0;
    let mut critical_count = 0;
    let mut unknown_count = 0;
    for c in &checks {
        match c.status {
            CheckStatus::Secure => secure_count += 1,
            CheckStatus::Warning => warning_count += 1,
            CheckStatus::Critical => critical_count += 1,
            CheckStatus::Unknown | CheckStatus::NotApplicable => unknown_count += 1,
        }
    }

    Ok(SecurityOverview {
        hostname: inv.hostname,
        os_version: inv.os_version,
        secure_count,
        warning_count,
        critical_count,
        unknown_count,
        open_incidents_count: incidents
            .iter()
            .filter(|i| i.status != IncidentStatus::Resolved)
            .count(),
        baselines_modified_count: baselines
            .iter()
            .filter(|b| b.status != BaselineStatus::Baseline)
            .count(),
        active_leases_count: leases.len(),
        orphaned_permissions_count: perms
            .iter()
            .filter(|p| p.current_status == PermissionStatus::Orphaned)
            .count(),
        last_scan_at: checks.first().map(|c| c.checked_at.clone()),
        collectors,
    })
}

#[tauri::command]
pub async fn scan_security_posture(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<SecurityCheck>, String> {
    let db = Arc::clone(&state.db);
    let checks = tauri::async_runtime::spawn_blocking(move || {
        let (checks, baselines_res, pers, tools) = std::thread::scope(|s| {
            let h_checks = s.spawn(posture::collect_security_posture);
            let h_baselines = s.spawn(|| fim::verify_all_baselines(db.as_ref()));
            let h_pers = s.spawn(persistence::collect_persistence);
            let h_tools = s.spawn(ai_tools::collect_ai_tools);
            (
                h_checks.join().unwrap_or_default(),
                h_baselines.join().unwrap_or_else(|_| Err("fim thread panicked".to_string())),
                h_pers.join().unwrap_or_default(),
                h_tools.join().unwrap_or_default(),
            )
        });

        for check in &checks {
            db.upsert_security_check(check).map_err(|e| e.to_string())?;
        }
        let _ = db.upsert_collector_status("posture", "ok", Some(&format!("{} checks", checks.len())));

        let baselines = baselines_res?;
        let _ = db.upsert_collector_status("fim", "ok", Some(&format!("{} baselines", baselines.len())));
        let _ = db.upsert_collector_status("persistence", "ok", Some(&format!("{} items", pers.len())));
        let _ = db.upsert_collector_status("ai_tools", "ok", Some(&format!("{} configs", tools.len())));

        rules::evaluate_incidents(db.as_ref(), &checks, &pers, &baselines, &tools)?;
        Ok::<Vec<SecurityCheck>, String>(checks)
    })
    .await
    .map_err(|e| e.to_string())??;

    let _ = app.emit("permissions-updated", ());
    Ok(checks)
}

#[tauri::command]
pub async fn get_security_overview(state: State<'_, AppState>) -> Result<SecurityOverview, String> {
    let db = Arc::clone(&state.db);
    tauri::async_runtime::spawn_blocking(move || build_security_overview(db.as_ref()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn list_security_checks(state: State<'_, AppState>) -> Result<Vec<SecurityCheck>, String> {
    state.db.list_security_checks().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_system_inventory() -> Result<SystemInventory, String> {
    tauri::async_runtime::spawn_blocking(posture::collect_system_inventory)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_applications(state: State<'_, AppState>) -> Result<Vec<InstalledApp>, String> {
    let db = Arc::clone(&state.db);
    tauri::async_runtime::spawn_blocking(move || {
        let apps = inventory::collect_applications();
        let _ = db.upsert_collector_status("applications", "ok", Some(&format!("{} apps", apps.len())));
        apps
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_processes(state: State<'_, AppState>) -> Result<Vec<ProcessInfo>, String> {
    let db = Arc::clone(&state.db);
    tauri::async_runtime::spawn_blocking(move || {
        let procs = processes::collect_processes();
        let _ = db.upsert_collector_status("processes", "ok", Some(&format!("{} processes", procs.len())));
        procs
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_network_monitor_snapshot(
    state: State<'_, AppState>,
) -> Result<NetworkMonitorSnapshot, String> {
    let db = Arc::clone(&state.db);
    tauri::async_runtime::spawn_blocking(move || {
        let snap = network::collect_network_monitor_snapshot();
        let _ = db.upsert_collector_status(
            "network",
            "ok",
            Some(&format!("{} endpoints", snap.connections.len())),
        );
        snap
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_persistence_items(
    state: State<'_, AppState>,
) -> Result<Vec<PersistenceItem>, String> {
    let db = Arc::clone(&state.db);
    tauri::async_runtime::spawn_blocking(move || {
        let items = persistence::collect_persistence();
        let _ = db.upsert_collector_status("persistence", "ok", Some(&format!("{} items", items.len())));
        items
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_file_baselines(state: State<'_, AppState>) -> Result<Vec<FileBaseline>, String> {
    state.db.list_file_baselines().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn add_file_baseline(state: State<'_, AppState>, path: String) -> Result<i64, String> {
    let db = Arc::clone(&state.db);
    tauri::async_runtime::spawn_blocking(move || fim::add_or_update_baseline(db.as_ref(), &path))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn verify_file_baselines(
    state: State<'_, AppState>,
) -> Result<Vec<FileBaseline>, String> {
    let db = Arc::clone(&state.db);
    tauri::async_runtime::spawn_blocking(move || {
        let baselines = fim::verify_all_baselines(db.as_ref())?;
        let _ = db.upsert_collector_status("fim", "ok", Some(&format!("{} baselines", baselines.len())));
        Ok(baselines)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn remove_file_baseline(state: State<'_, AppState>, id: i64) -> Result<(), String> {
    state.db.delete_file_baseline(id).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_firewall_snapshot(state: State<'_, AppState>) -> Result<FirewallSnapshot, String> {
    let db = Arc::clone(&state.db);
    tauri::async_runtime::spawn_blocking(move || {
        let snap = firewall::collect_firewall_snapshot();
        let _ = db.upsert_collector_status("firewall", "ok", Some(&format!("{} rules", snap.rules.len())));
        snap
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn list_ai_tools(state: State<'_, AppState>) -> Result<Vec<AiToolEntry>, String> {
    let db = Arc::clone(&state.db);
    tauri::async_runtime::spawn_blocking(move || {
        let tools = ai_tools::collect_ai_tools();
        let _ = db.upsert_collector_status("ai_tools", "ok", Some(&format!("{} configs", tools.len())));
        tools
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_incidents(state: State<'_, AppState>) -> Result<Vec<Incident>, String> {
    state.db.list_incidents().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn update_incident_status(
    app: AppHandle,
    state: State<'_, AppState>,
    id: i64,
    status: IncidentStatus,
) -> Result<(), String> {
    state
        .db
        .update_incident_status(id, status)
        .map_err(|e| e.to_string())?;
    let _ = app.emit("permissions-updated", ());
    Ok(())
}

#[tauri::command]
pub async fn export_security_report(
    app: AppHandle,
    state: State<'_, AppState>,
    format: ReportFormat,
) -> Result<ExportResult, String> {
    let db = Arc::clone(&state.db);
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| e.to_string())?
        .join("reports");

    tauri::async_runtime::spawn_blocking(move || {
        let overview = build_security_overview(db.as_ref())?;
        let checks = db.list_security_checks().map_err(|e| e.to_string())?;
        let incidents = db.list_incidents().map_err(|e| e.to_string())?;
        let perms_count = db.list_permissions().map_err(|e| e.to_string())?.len();
        let (pers, apps_count) = std::thread::scope(|s| {
            let h_pers = s.spawn(persistence::collect_persistence);
            let h_apps = s.spawn(|| inventory::collect_applications().len());
            (
                h_pers.join().unwrap_or_default(),
                h_apps.join().unwrap_or(0),
            )
        });

        let ctx = reports::ReportContext {
            overview: &overview,
            checks: &checks,
            incidents: &incidents,
            persistence: &pers,
            apps_count,
            perms_count,
        };
        reports::export_report_to_dir(&dir, format, &ctx)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn list_managed_firewall_rules(
    state: State<'_, AppState>,
) -> Result<Vec<ManagedFirewallRule>, String> {
    state
        .db
        .list_managed_firewall_rules()
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn apply_managed_firewall_rule(
    state: State<'_, AppState>,
    rule_name: String,
    app_path: String,
    direction: String,
) -> Result<i64, String> {
    let db = Arc::clone(&state.db);
    tauri::async_runtime::spawn_blocking(move || {
        firewall::apply_managed_block_rule(db.as_ref(), &rule_name, &app_path, &direction)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn rollback_managed_firewall_rule(
    state: State<'_, AppState>,
    id: i64,
) -> Result<(), String> {
    let db = Arc::clone(&state.db);
    tauri::async_runtime::spawn_blocking(move || firewall::rollback_managed_rule(db.as_ref(), id))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn verify_file_signature(path: String) -> Result<SignatureCheckResult, String> {
    tauri::async_runtime::spawn_blocking(move || signature::verify_file_signature(&path))
        .await
        .map_err(|e| e.to_string())
}
