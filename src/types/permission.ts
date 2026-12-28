export type AppType = "win32" | "uwp" | "unknown";

export type RegistryHive = "hkcu" | "hklm";

export type PermissionStatus = "allow" | "deny" | "orphaned";

export interface AppPermission {
  id: number;
  app_identifier: string;
  registry_key_name: string;
  display_name: string;
  app_type: AppType;
  registry_hive: RegistryHive;
  capability: string;
  current_status: PermissionStatus;
  is_trusted: boolean;
  last_checked_at: string;
}

export type RevokeMode = "ttl" | "on_exit";

export type LeaseStatus = "active" | "revoked" | "cancelled" | "failed";

export interface PermissionLease {
  id: number;
  app_permission_id: number;
  revoke_mode: RevokeMode;
  expires_at: string | null;
  target_pid: number | null;
  process_name: string | null;
  status: LeaseStatus;
  created_at: string;
  revoked_at: string | null;
}

export type AuditAction =
  | "grant_detected"
  | "auto_revoked_ttl"
  | "auto_revoked_exit"
  | "manual_revoked"
  | "orphan_detected"
  | "orphan_cleaned"
  | "trusted_updated"
  | "deep_clean_run"
  | "debloat_applied"
  | "debloat_reverted"
  | "memory_cleaned";

export interface AuditLog {
  id: number;
  app_identifier: string;
  display_name: string;
  capability: string;
  action: AuditAction;
  details: string | null;
  created_at: string;
}

export interface AppSettings {
  default_ttl_minutes: number;
  notify_on_new_grant: boolean;
  ignore_unmounted_drives: boolean;
  orphan_scan_interval_hours: number;
}
