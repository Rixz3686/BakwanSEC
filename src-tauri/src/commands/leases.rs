use crate::commands::AppState;
use crate::models::lease::{LeaseStatus, NewPermissionLease, PermissionLease, RevokeMode};
use chrono::{Duration, Utc};
use tauri::{AppHandle, Emitter, State};

#[tauri::command]
pub fn create_ttl_lease(
    app: AppHandle,
    state: State<'_, AppState>,
    permission_id: i64,
    minutes: u32,
) -> Result<i64, String> {
    if minutes == 0 {
        return Err("minutes must be greater than 0".to_string());
    }
    let _ = state
        .db
        .get_permission_by_id(permission_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("permission {permission_id} not found"))?;

    let now = Utc::now();
    let expires_at = now + Duration::minutes(i64::from(minutes));
    let id = state
        .db
        .create_lease(&NewPermissionLease {
            app_permission_id: permission_id,
            revoke_mode: RevokeMode::Ttl,
            expires_at: Some(expires_at.to_rfc3339()),
            target_pid: None,
            process_name: None,
            created_at: now.to_rfc3339(),
        })
        .map_err(|e| e.to_string())?;

    let _ = app.emit("permissions-updated", ());
    Ok(id)
}

#[tauri::command]
pub fn create_on_exit_lease(
    app: AppHandle,
    state: State<'_, AppState>,
    permission_id: i64,
) -> Result<i64, String> {
    let perm = state
        .db
        .get_permission_by_id(permission_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("permission {permission_id} not found"))?;

    let (target_pid, process_name) = match state
        .processes
        .find_process_by_exe_path(&perm.app_identifier)
    {
        Some((pid, name)) => (Some(pid), Some(name)),
        None => (None, Some(perm.display_name.clone())),
    };

    let id = state
        .db
        .create_lease(&NewPermissionLease {
            app_permission_id: permission_id,
            revoke_mode: RevokeMode::OnExit,
            expires_at: None,
            target_pid,
            process_name,
            created_at: Utc::now().to_rfc3339(),
        })
        .map_err(|e| e.to_string())?;

    let _ = app.emit("permissions-updated", ());
    Ok(id)
}

#[tauri::command]
pub fn list_active_leases(state: State<'_, AppState>) -> Result<Vec<PermissionLease>, String> {
    state.db.list_active_leases().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn cancel_lease(
    app: AppHandle,
    state: State<'_, AppState>,
    lease_id: i64,
) -> Result<(), String> {
    let now = Utc::now().to_rfc3339();
    state
        .db
        .update_lease_status(lease_id, LeaseStatus::Cancelled, Some(&now))
        .map_err(|e| e.to_string())?;
    let _ = app.emit("permissions-updated", ());
    Ok(())
}
