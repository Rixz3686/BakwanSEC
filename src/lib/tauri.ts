import { invoke } from "@tauri-apps/api/core";
import type {
  AppPermission,
  AppSettings,
  AuditLog,
  PermissionLease,
} from "../types/permission";
import type {
  AiToolEntry,
  ExportResult,
  FirewallSnapshot,
  Incident,
  IncidentStatus,
  InstalledApp,
  ManagedFirewallRule,
  MemoryAutoConfig,
  MemoryCleanReport,
  MemorySnapshot,
  NetworkMonitorSnapshot,
  PersistenceItem,
  ProcessInfo,
  ReportFormat,
  RevokeResult,
  SecurityCheck,
  SecurityOverview,
  SignatureCheckResult,
  SystemInventory,
} from "../types/security";
import type {
  DebloatRunResult,
  DebloatSnapshot,
  DeepCleanOverview,
  DeepCleanRunReport,
  ProjectCacheEntry,
} from "../types/maintenance";

export const scanPermissions = () => invoke<AppPermission[]>("scan_permissions");

export const listPermissions = () => invoke<AppPermission[]>("list_permissions");

export const revokePermissionNow = (permissionId: number) =>
  invoke<RevokeResult>("revoke_permission_now", { permissionId });

export const cleanOrphanPermission = (permissionId: number) =>
  invoke<void>("clean_orphan_permission", { permissionId });

export const setPermissionTrusted = (permissionId: number, trusted: boolean) =>
  invoke<void>("set_permission_trusted", { permissionId, trusted });

export const listAuditLogs = (limit = 100) =>
  invoke<AuditLog[]>("list_audit_logs", { limit });

export const createTtlLease = (permissionId: number, minutes: number) =>
  invoke<number>("create_ttl_lease", { permissionId, minutes });

export const createOnExitLease = (permissionId: number) =>
  invoke<number>("create_on_exit_lease", { permissionId });

export const listActiveLeases = () =>
  invoke<PermissionLease[]>("list_active_leases");

export const cancelLease = (leaseId: number) =>
  invoke<void>("cancel_lease", { leaseId });

export const getSettings = () => invoke<AppSettings>("get_settings");

export const updateSettings = (settings: AppSettings) =>
  invoke<void>("update_settings", { settings });

export const getElevationStatus = () => invoke<boolean>("get_elevation_status");

export const relaunchAsAdmin = () => invoke<void>("relaunch_as_admin");

export const getAutoStartup = () => invoke<boolean>("get_auto_startup");

export const setAutoStartup = (enabled: boolean) =>
  invoke<boolean>("set_auto_startup", { enabled });

export const getSecurityOverview = () =>
  invoke<SecurityOverview>("get_security_overview");

export const scanSecurityPosture = () =>
  invoke<SecurityCheck[]>("scan_security_posture");

export const listSecurityChecks = () =>
  invoke<SecurityCheck[]>("list_security_checks");

export const getSystemInventory = () =>
  invoke<SystemInventory>("get_system_inventory");

export const listApplications = () =>
  invoke<InstalledApp[]>("list_applications");

export const listProcesses = () => invoke<ProcessInfo[]>("list_processes");

export const terminateProcess = (pid: number) =>
  invoke<string>("terminate_process", { pid });

export const getNetworkMonitorSnapshot = () =>
  invoke<NetworkMonitorSnapshot>("get_network_monitor_snapshot");

export const listPersistenceItems = () =>
  invoke<PersistenceItem[]>("list_persistence_items");

export const getFirewallSnapshot = () =>
  invoke<FirewallSnapshot>("get_firewall_snapshot");

export const setFirewallRuleEnabled = (ruleName: string, enabled: boolean) =>
  invoke<void>("set_firewall_rule_enabled", { ruleName, enabled });

export const deleteFirewallRule = (ruleName: string) =>
  invoke<void>("delete_firewall_rule", { ruleName });

export const listAiTools = () => invoke<AiToolEntry[]>("list_ai_tools");

export const listIncidents = () => invoke<Incident[]>("list_incidents");

export const updateIncidentStatus = (id: number, status: IncidentStatus) =>
  invoke<void>("update_incident_status", { id, status });

export const exportSecurityReport = (format: ReportFormat) =>
  invoke<ExportResult>("export_security_report", { format });

export const listManagedFirewallRules = () =>
  invoke<ManagedFirewallRule[]>("list_managed_firewall_rules");

export const applyManagedFirewallRule = (
  ruleName: string,
  appPath: string,
  direction: string,
) => invoke<number>("apply_managed_firewall_rule", { ruleName, appPath, direction });

export const rollbackManagedFirewallRule = (id: number) =>
  invoke<void>("rollback_managed_firewall_rule", { id });

export const verifyFileSignature = (path: string) =>
  invoke<SignatureCheckResult>("verify_file_signature", { path });

export const getDeepCleanOverview = (estimateSizes = false) =>
  invoke<DeepCleanOverview>("get_deep_clean_overview", { estimateSizes });

export const scanProjectCaches = (roots: string[]) =>
  invoke<ProjectCacheEntry[]>("scan_project_caches", { roots });

export const autoDetectProjectCaches = () =>
  invoke<ProjectCacheEntry[]>("auto_detect_project_caches");

export const runDeepCleanTasks = (taskIds: string[], projectCachePaths: string[]) =>
  invoke<DeepCleanRunReport>("run_deep_clean_tasks", { taskIds, projectCachePaths });

export const getDebloatSnapshot = () =>
  invoke<DebloatSnapshot>("get_debloat_snapshot");

export const applyDebloatTweaks = (tweakIds: string[], dryRun: boolean) =>
  invoke<DebloatRunResult>("apply_debloat_tweaks", { tweakIds, dryRun });

export const revertLastDebloatBackup = () =>
  invoke<DebloatRunResult>("revert_last_debloat_backup");

export const getMemorySnapshot = () =>
  invoke<MemorySnapshot>("get_memory_snapshot");

export const runMemoryClean = (areaIds: string[]) =>
  invoke<MemoryCleanReport>("run_memory_clean", { areaIds });

export const updateMemoryAutoConfig = (config: MemoryAutoConfig) =>
  invoke<MemoryAutoConfig>("update_memory_auto_config", { config });
