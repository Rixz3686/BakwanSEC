import { invoke } from "@tauri-apps/api/core";
import { cachedFetch, clearAllCache, invalidateCache } from "./cache";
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
  DeviceDetails,
  DriverBackupResult,
  LiveSystemMetrics,
  NetworkToolsSnapshot,
  OptimizeControlsSnapshot,
  PolicyEntry,
  PolicyRemoveResult,
  ProjectCacheEntry,
  RepairStepResult,
  SystemTweakItem,
  WindowsServiceInfo,
} from "../types/maintenance";

export const scanPermissions = async () => {
  try {
    return await invoke<AppPermission[]>("scan_permissions");
  } finally {
    clearAllCache();
  }
};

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
  cachedFetch("security_overview", () => invoke<SecurityOverview>("get_security_overview"), 15_000);

export const scanSecurityPosture = async () => {
  try {
    return await invoke<SecurityCheck[]>("scan_security_posture");
  } finally {
    clearAllCache();
  }
};

export const listSecurityChecks = () =>
  cachedFetch("security_checks", () => invoke<SecurityCheck[]>("list_security_checks"), 15_000);

export const getSystemInventory = () =>
  cachedFetch("system_inventory", () => invoke<SystemInventory>("get_system_inventory"), 60_000);

export const listApplications = () =>
  cachedFetch("applications", () => invoke<InstalledApp[]>("list_applications"), 60_000);

export const listProcesses = () => invoke<ProcessInfo[]>("list_processes");

export const terminateProcess = (pid: number) =>
  invoke<string>("terminate_process", { pid });

export const getNetworkMonitorSnapshot = () =>
  invoke<NetworkMonitorSnapshot>("get_network_monitor_snapshot");

export const listPersistenceItems = () =>
  cachedFetch("persistence", () => invoke<PersistenceItem[]>("list_persistence_items"), 30_000);

export const getFirewallSnapshot = () =>
  cachedFetch("firewall", () => invoke<FirewallSnapshot>("get_firewall_snapshot"), 20_000);

export const setFirewallRuleEnabled = async (ruleName: string, enabled: boolean) => {
  try {
    return await invoke<void>("set_firewall_rule_enabled", { ruleName, enabled });
  } finally {
    invalidateCache("firewall");
  }
};

export const deleteFirewallRule = async (ruleName: string) => {
  try {
    return await invoke<void>("delete_firewall_rule", { ruleName });
  } finally {
    invalidateCache("firewall");
  }
};

export const listAiTools = () =>
  cachedFetch("ai_tools", () => invoke<AiToolEntry[]>("list_ai_tools"), 60_000);

export const listIncidents = () =>
  cachedFetch("incidents", () => invoke<Incident[]>("list_incidents"), 15_000);

export const updateIncidentStatus = async (id: number, status: IncidentStatus) => {
  try {
    return await invoke<void>("update_incident_status", { id, status });
  } finally {
    invalidateCache("incidents");
  }
};

export const exportSecurityReport = (format: ReportFormat) =>
  invoke<ExportResult>("export_security_report", { format });

export const listManagedFirewallRules = () =>
  invoke<ManagedFirewallRule[]>("list_managed_firewall_rules");

export const applyManagedFirewallRule = async (
  ruleName: string,
  appPath: string,
  direction: string,
) => {
  try {
    return await invoke<number>("apply_managed_firewall_rule", { ruleName, appPath, direction });
  } finally {
    invalidateCache("firewall");
  }
};

export const rollbackManagedFirewallRule = async (id: number) => {
  try {
    return await invoke<void>("rollback_managed_firewall_rule", { id });
  } finally {
    invalidateCache("firewall");
  }
};

export const verifyFileSignature = (path: string) =>
  invoke<SignatureCheckResult>("verify_file_signature", { path });

export const toggleStartupItem = async (item: PersistenceItem, enable: boolean) => {
  try {
    return await invoke<string>("toggle_startup_item", { item, enable });
  } finally {
    invalidateCache("persistence");
  }
};

export const deleteStartupItem = async (item: PersistenceItem) => {
  try {
    return await invoke<string>("delete_startup_item", { item });
  } finally {
    invalidateCache("persistence");
  }
};

export const addStartupItem = async (name: string, command: string, scope: string) => {
  try {
    return await invoke<string>("add_startup_item", { name, command, scope });
  } finally {
    invalidateCache("persistence");
  }
};

export const openItemLocation = (path: string) =>
  invoke<void>("open_item_location", { path });

export const runDefenderQuickScan = () =>
  invoke<string>("run_defender_quick_scan");

export const updateDefenderSignatures = () =>
  invoke<string>("update_defender_signatures");

export const openWindowsSecurity = () =>
  invoke<void>("open_windows_security");

export const openSecurityUri = (uriKey: string) =>
  invoke<void>("open_security_uri", { uriKey });

export const getDeepCleanOverview = (estimateSizes = false) =>
  estimateSizes
    ? invoke<DeepCleanOverview>("get_deep_clean_overview", { estimateSizes })
    : cachedFetch("deep_clean", () => invoke<DeepCleanOverview>("get_deep_clean_overview", { estimateSizes: false }), 30_000);

export const scanProjectCaches = (roots: string[]) =>
  invoke<ProjectCacheEntry[]>("scan_project_caches", { roots });

export const autoDetectProjectCaches = () =>
  invoke<ProjectCacheEntry[]>("auto_detect_project_caches");

export const runDeepCleanTasks = async (taskIds: string[], projectCachePaths: string[]) => {
  try {
    return await invoke<DeepCleanRunReport>("run_deep_clean_tasks", { taskIds, projectCachePaths });
  } finally {
    invalidateCache("deep_clean");
  }
};

export const getDebloatSnapshot = () =>
  cachedFetch("debloat", () => invoke<DebloatSnapshot>("get_debloat_snapshot"), 30_000);

export const applyDebloatTweaks = async (tweakIds: string[], dryRun: boolean) => {
  try {
    return await invoke<DebloatRunResult>("apply_debloat_tweaks", { tweakIds, dryRun });
  } finally {
    invalidateCache("debloat");
  }
};

export const revertLastDebloatBackup = async () => {
  try {
    return await invoke<DebloatRunResult>("revert_last_debloat_backup");
  } finally {
    invalidateCache("debloat");
  }
};

export const getMemorySnapshot = () =>
  invoke<MemorySnapshot>("get_memory_snapshot");

export const runMemoryClean = (areaIds: string[]) =>
  invoke<MemoryCleanReport>("run_memory_clean", { areaIds });

export const updateMemoryAutoConfig = (config: MemoryAutoConfig) =>
  invoke<MemoryAutoConfig>("update_memory_auto_config", { config });

export const getNetworkToolsSnapshot = () =>
  cachedFetch("network_tools", () => invoke<NetworkToolsSnapshot>("get_network_tools_snapshot"), 30_000);

export const setAdapterDns = async (adapterName: string, ipv4: string[], ipv6: string[]) => {
  try {
    return await invoke<string>("set_adapter_dns", { adapterName, ipv4, ipv6 });
  } finally {
    invalidateCache("network_tools");
  }
};

export const resetAdapterDns = async (adapterName: string) => {
  try {
    return await invoke<string>("reset_adapter_dns", { adapterName });
  } finally {
    invalidateCache("network_tools");
  }
};

export const runNetworkAction = async (action: string) => {
  try {
    return await invoke<string>("run_network_action", { action });
  } finally {
    invalidateCache("network_tools");
  }
};

export const toggleNetworkTweak = async (tweakId: string, enable: boolean) => {
  try {
    return await invoke<string>("toggle_network_tweak", { tweakId, enable });
  } finally {
    invalidateCache("network_tools");
  }
};

export const listWindowsServices = () =>
  cachedFetch("services_list", () => invoke<WindowsServiceInfo[]>("list_windows_services"), 30_000);

export const controlWindowsService = async (name: string, action: string) => {
  try {
    return await invoke<string>("control_windows_service", { name, action });
  } finally {
    invalidateCache("services_list");
  }
};

export const setServiceStartupType = async (name: string, startupType: string) => {
  try {
    return await invoke<string>("set_service_startup_type", { name, startupType });
  } finally {
    invalidateCache("services_list");
  }
};

export const listWindowsPolicies = () =>
  cachedFetch("policies", () => invoke<PolicyEntry[]>("list_windows_policies"), 30_000);

export const removeWindowsPolicies = async (items: PolicyEntry[]) => {
  try {
    return await invoke<PolicyRemoveResult>("remove_windows_policies", { items });
  } finally {
    invalidateCache("policies");
  }
};

export const runRepairStep = (stepId: string, repairMode: boolean) =>
  invoke<RepairStepResult>("run_repair_step", { stepId, repairMode });

export const cancelRepairOperation = () =>
  invoke<string>("cancel_repair_operation");

export const launchDiagnosticTool = (toolId: string) =>
  invoke<string>("launch_diagnostic_tool", { toolId });

export const getDeviceDetails = () =>
  cachedFetch("device_details", () => invoke<DeviceDetails>("get_device_details"), 120_000);

export const getLiveSystemMetrics = () =>
  invoke<LiveSystemMetrics>("get_live_system_metrics");

export const pickFolderDialog = () =>
  invoke<string | null>("pick_folder_dialog");

export const exportDriversBackup = (destinationRoot: string) =>
  invoke<DriverBackupResult>("export_drivers_backup", { destinationRoot });

export const listSystemTweaks = (section: "privacy" | "features" | "optimize") =>
  cachedFetch(`tweaks:${section}`, () => invoke<SystemTweakItem[]>("list_system_tweaks", { section }), 30_000);

export const setSystemTweak = async (id: string, enabled: boolean) => {
  try {
    return await invoke<string>("set_system_tweak", { id, enabled });
  } finally {
    invalidateCache("tweaks:");
  }
};

export const openNetworkSettings = (target: "settings" | "adapters") =>
  invoke<void>("open_network_settings", { target });

export const getOptimizeControls = () =>
  cachedFetch("optimize_controls", () => invoke<OptimizeControlsSnapshot>("get_optimize_controls"), 30_000);

export const setActivePowerPlan = async (guid: string) => {
  try {
    return await invoke<string>("set_active_power_plan", { guid });
  } finally {
    invalidateCache("optimize_controls");
  }
};

export const addUltimatePowerPlan = async () => {
  try {
    return await invoke<string>("add_ultimate_power_plan");
  } finally {
    invalidateCache("optimize_controls");
  }
};

export const createCustomPowerPlan = async (baseGuid: string, name: string) => {
  try {
    return await invoke<string>("create_custom_power_plan", { baseGuid, name });
  } finally {
    invalidateCache("optimize_controls");
  }
};

export const setWindowsUpdateMode = async (mode: string) => {
  try {
    return await invoke<string>("set_windows_update_mode", { mode });
  } finally {
    invalidateCache("optimize_controls");
  }
};

export function prefetchTabData(tab: string): void {
  const noop = () => {};
  switch (tab) {
    case "posture":
      listSecurityChecks().catch(noop);
      break;
    case "incidents":
      listIncidents().catch(noop);
      break;
    case "applications":
      listApplications().catch(noop);
      break;
    case "persistence":
      listPersistenceItems().catch(noop);
      break;
    case "ai_tools":
      listAiTools().catch(noop);
      break;
    case "firewall":
      getFirewallSnapshot().catch(noop);
      break;
    case "deep_clean":
      getDeepCleanOverview(false).catch(noop);
      break;
    case "win_debloat":
      getDebloatSnapshot().catch(noop);
      break;
    case "optimize":
      getOptimizeControls().catch(noop);
      listSystemTweaks("optimize").catch(noop);
      break;
    case "features":
      listSystemTweaks("features").catch(noop);
      break;
    case "device":
      getDeviceDetails().catch(noop);
      break;
    case "services":
      listWindowsServices().catch(noop);
      break;
    case "policies":
      listWindowsPolicies().catch(noop);
      break;
    case "privacy":
      listSystemTweaks("privacy").catch(noop);
      break;
  }
}
