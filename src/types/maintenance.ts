export interface DriveInfo {
  letter: string;
  label: string;
  free_bytes: number;
  total_bytes: number;
}

export interface CleanTaskInfo {
  id: string;
  name: string;
  category: string;
  description: string;
  risk: string;
  requires_admin: boolean;
  estimated_bytes: number | null;
  available: boolean;
}

export interface DeepCleanOverview {
  drives: DriveInfo[];
  tasks: CleanTaskInfo[];
  is_admin: boolean;
}

export interface ProjectCacheEntry {
  path: string;
  cache_type: string;
  size_bytes: number;
}

export interface CleanTaskResult {
  task_id: string;
  status: string;
  detail: string;
  freed_bytes: number;
  duration_ms: number;
  logs: string[];
}

export interface DeepCleanRunReport {
  total_freed_bytes: number;
  results: CleanTaskResult[];
}

export interface DeepCleanProgressEvent {
  current_index: number;
  total_tasks: number;
  current_task_id: string;
  phase: "running" | "completed";
  completed_result: CleanTaskResult | null;
  total_freed_bytes: number;
}

export interface DebloatTweakInfo {
  id: string;
  name: string;
  category: string;
  description: string;
  risk: string;
  requires_admin: boolean;
  applied: boolean;
  current_state: string;
  reversible: boolean;
}

export interface DebloatPreset {
  id: string;
  name: string;
  description: string;
  tweak_ids: string[];
}

export interface DebloatBackupSummary {
  filename: string;
  created_at: string;
  entry_count: number;
}

export interface DebloatSnapshot {
  is_admin: boolean;
  process_count: number;
  running_services: number;
  total_ram_gb: number;
  svchost_current_kb: number;
  svchost_target_kb: number;
  tweaks: DebloatTweakInfo[];
  presets: DebloatPreset[];
  backups: DebloatBackupSummary[];
}

export interface DebloatRunResult {
  dry_run: boolean;
  applied_count: number;
  skipped_count: number;
  warning_count: number;
  backup_file: string | null;
  logs: string[];
}

export interface NetworkAdapterInfo {
  name: string;
  description: string;
  status: string;
  ipv4_dns: string[];
  ipv6_dns: string[];
}

export interface NetworkTweakInfo {
  id: string;
  title: string;
  description: string;
  applied: boolean;
  requires_admin: boolean;
}

export interface NetworkToolsSnapshot {
  adapters: NetworkAdapterInfo[];
  tweaks: NetworkTweakInfo[];
  is_admin: boolean;
}

export interface WindowsServiceInfo {
  name: string;
  display_name: string;
  status: string;
  startup_type: string;
  description: string;
}

export interface PolicyEntry {
  id: string;
  hive: string;
  registry_path: string;
  value_name: string;
  value_data: string;
  category: string;
}

export interface PolicyRemoveResult {
  removed_count: number;
  backup_file: string | null;
  errors: string[];
}

export interface RepairStepResult {
  step_id: string;
  status: "ok" | "warning" | "error";
  exit_code: number;
  output: string;
  reboot_required: boolean;
}

export interface GpuInfo {
  name: string;
  driver_version: string;
}

export interface StorageDeviceInfo {
  model: string;
  media_type: string;
  size_gb: number;
}

export interface NetAdapterSummary {
  name: string;
  description: string;
  mac_address: string;
}

export interface BatteryInfo {
  present: boolean;
  name: string;
  device_id: string;
  manufacturer: string;
  status: string;
  chemistry: string;
  charge_percent: number | null;
  remaining_capacity_mwh: number | null;
  design_capacity_mwh: number | null;
  full_charge_capacity_mwh: number | null;
  health_percent: number | null;
  cycle_count: number | null;
  design_voltage_mv: number | null;
  estimated_runtime_min: number | null;
}

export interface DeviceDetails {
  hostname: string;
  os_name: string;
  os_version: string;
  os_build: string;
  architecture: string;
  cpu_brand: string;
  cpu_cores: number;
  total_memory_mb: number;
  motherboard: string;
  bios_version: string;
  gpus: GpuInfo[];
  storage: StorageDeviceInfo[];
  network_adapters: NetAdapterSummary[];
  battery: BatteryInfo;
}

export interface DriverBackupResult {
  destination_folder: string;
  exported_inf_count: number;
  output: string;
}

export interface SystemTweakItem {
  id: string;
  section: string;
  group: string;
  name: string;
  description: string;
  enabled: boolean;
  requires_admin: boolean;
}

export interface PowerPlanInfo {
  guid: string;
  name: string;
  active: boolean;
}

export interface OptimizeControlsSnapshot {
  power_plans: PowerPlanInfo[];
  windows_update_mode: string;
}

export interface LiveSystemMetrics {
  cpu_usage_pct: number;
  cpu_cores: number;
  ram_usage_pct: number;
  ram_used_gb: number;
  ram_total_gb: number;
  disk_usage_pct: number;
  disk_used_gb: number;
  disk_total_gb: number;
  net_up_mbps: number;
  net_down_mbps: number;
  uptime_seconds: number;
}
