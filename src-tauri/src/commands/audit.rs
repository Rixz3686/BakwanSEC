use crate::commands::AppState;
use crate::engine::orphan::{clean_orphan, run_audit_scan};
use crate::models::audit_log::{AuditAction, AuditLog, NewAuditLog};
use crate::models::permission::{AppPermission, AppType, PermissionStatus};
use chrono::Utc;
use serde::Serialize;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, State};

#[derive(Debug, Clone, Serialize)]
pub struct RevokeResult {
    pub terminated_pids: Vec<u32>,
    pub note: String,
}

#[tauri::command]
pub async fn scan_permissions(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<AppPermission>, String> {
    let db = Arc::clone(&state.db);
    let provider = Arc::clone(&state.provider);
    let perms = tauri::async_runtime::spawn_blocking(move || {
        run_audit_scan(db.as_ref(), provider.as_ref())
    })
    .await
    .map_err(|e| e.to_string())??;
    let _ = app.emit("permissions-updated", ());
    Ok(perms)
}

#[tauri::command]
pub fn list_permissions(state: State<'_, AppState>) -> Result<Vec<AppPermission>, String> {
    state.db.list_permissions().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn revoke_permission_now(
    app: AppHandle,
    state: State<'_, AppState>,
    permission_id: i64,
) -> Result<RevokeResult, String> {
    let db = Arc::clone(&state.db);
    let provider = Arc::clone(&state.provider);
    let result = tauri::async_runtime::spawn_blocking(move || {
        let perm = db
            .get_permission_by_id(permission_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("permission {permission_id} not found"))?;

        provider
            .revoke_permission(
                &perm.capability,
                perm.app_type,
                perm.registry_hive,
                &perm.registry_key_name,
            )
            .map_err(|e| e.to_string())?;

        let terminated_pids = crate::collectors::processes::terminate_matching_processes(
            &perm.app_identifier,
            &perm.display_name,
            perm.app_type,
        );

        let now = Utc::now().to_rfc3339();
        db.update_permission_status(permission_id, PermissionStatus::Deny, &now)
            .map_err(|e| e.to_string())?;

        let note = if !terminated_pids.is_empty() {
            format!(
                "Revoked and stopped {} active process(es) (PID: {:?}) so access ends immediately.",
                terminated_pids.len(),
                terminated_pids
            )
        } else if perm.app_type == AppType::Win32 {
            "Revoked in ConsentStore. Desktop (NonPackaged) apps apply blocks on next handle open or launch.".to_string()
        } else {
            "Revoked in ConsentStore. Access is blocked for future launches.".to_string()
        };

        db.insert_audit_log(&NewAuditLog {
            app_identifier: perm.app_identifier,
            display_name: perm.display_name,
            capability: perm.capability,
            action: AuditAction::ManualRevoked,
            details: Some(if terminated_pids.is_empty() {
                "revoked manually by user".to_string()
            } else {
                format!("revoked manually by user; stopped PIDs {:?}", terminated_pids)
            }),
            created_at: now,
        })
        .map_err(|e| e.to_string())?;

        Ok::<RevokeResult, String>(RevokeResult {
            terminated_pids,
            note,
        })
    })
    .await
    .map_err(|e| e.to_string())??;

    let _ = app.emit("permissions-updated", ());
    Ok(result)
}

#[tauri::command]
pub async fn clean_orphan_permission(
    app: AppHandle,
    state: State<'_, AppState>,
    permission_id: i64,
) -> Result<(), String> {
    let db = Arc::clone(&state.db);
    let provider = Arc::clone(&state.provider);
    tauri::async_runtime::spawn_blocking(move || {
        clean_orphan(db.as_ref(), provider.as_ref(), permission_id)
    })
    .await
    .map_err(|e| e.to_string())??;
    let _ = app.emit("permissions-updated", ());
    Ok(())
}

#[tauri::command]
pub fn set_permission_trusted(
    app: AppHandle,
    state: State<'_, AppState>,
    permission_id: i64,
    trusted: bool,
) -> Result<(), String> {
    let perm = state
        .db
        .get_permission_by_id(permission_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("permission {permission_id} not found"))?;

    state
        .db
        .set_permission_trusted(permission_id, trusted)
        .map_err(|e| e.to_string())?;

    state
        .db
        .insert_audit_log(&NewAuditLog {
            app_identifier: perm.app_identifier,
            display_name: perm.display_name,
            capability: perm.capability,
            action: AuditAction::TrustedUpdated,
            details: Some(format!("is_trusted={trusted}")),
            created_at: Utc::now().to_rfc3339(),
        })
        .map_err(|e| e.to_string())?;

    let _ = app.emit("permissions-updated", ());
    Ok(())
}

#[tauri::command]
pub fn list_audit_logs(state: State<'_, AppState>, limit: Option<usize>) -> Result<Vec<AuditLog>, String> {
    state
        .db
        .list_audit_logs(limit.unwrap_or(100))
        .map_err(|e| e.to_string())
}
