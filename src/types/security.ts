export type CheckStatus =
  | "secure"
  | "warning"
  | "critical"
  | "unknown"
  | "not_applicable";

export interface SecurityCheck {
  check_id: string;
  title: string;
  category: string;
  status: CheckStatus;
  observed_value: string;
  expected_value: string;
  explanation: string;
  risk: string;
  recommendation: string;
  checked_at: string;
}

export interface DiskInfo {
  name: string;
  mount_point: string;
  total_gb: number;
  available_gb: number;
  file_system: string;
}

export interface SystemInventory {
  hostname: string;
  os_name: string;
  os_version: string;
  os_build: string;
  architecture: string;
  uptime_seconds: number;
  cpu_brand: string;
  cpu_cores: number;
  total_memory_mb: number;
  used_memory_mb: number;
  disks: DiskInfo[];
}

export interface InstalledApp {
  name: string;
  version: string;
  publisher: string;
  install_location: string;
  uninstall_command: string;
  source_scope: string;
}

export interface ProcessInfo {
  pid: number;
  parent_pid: number | null;
  name: string;
  exe_path: string;
  cmd_line: string;
  memory_mb: number;
  cpu_percent: number;
  start_time: number;
}

export interface NetworkConnection {
  protocol: string;
  local_address: string;
  local_port: number;
  remote_address: string;
  remote_port: number;
  state: string;
  pid: number;
  process_name: string;
  exe_path: string | null;
  is_local: boolean;
  region_label: string;
  lat: number | null;
  lon: number | null;
}

export interface NetworkMonitorSnapshot {
  connections: NetworkConnection[];
  received_delta_bytes: number;
  transmitted_delta_bytes: number;
  total_received_bytes: number;
  total_transmitted_bytes: number;
  timestamp: string;
}

export type BaselineStatus = "baseline" | "modified" | "missing";

export interface FileBaseline {
  id: number;
  path: string;
  sha256: string;
  size_bytes: number;
  modified_at: string;
  status: BaselineStatus;
  last_hash: string;
  last_checked_at: string;
}

export interface PersistenceItem {
  mechanism: string;
  name: string;
  command: string;
  scope: string;
  risk_level: string;
  risk_reason: string | null;
}

export interface FirewallProfile {
  name: string;
  enabled: boolean | null;
}

export interface FirewallRule {
  name: string;
  action: string;
  direction: string;
  enabled: boolean;
  protocol: string;
  local_port: string;
  app_path: string;
}

export interface FirewallSnapshot {
  profiles: FirewallProfile[];
  rules: FirewallRule[];
}

export interface AiToolEntry {
  tool_name: string;
  config_path: string;
  sha256: string;
  server_names: string[];
  risk_flags: string[];
}

export type IncidentSeverity = "low" | "medium" | "high" | "critical";
export type IncidentConfidence = "low" | "medium" | "high";
export type IncidentStatus = "open" | "acknowledged" | "resolved";

export interface Incident {
  id: number;
  rule_id: string;
  title: string;
  severity: IncidentSeverity;
  confidence: IncidentConfidence;
  status: IncidentStatus;
  summary: string;
  evidence: string;
  recommendation: string;
  created_at: string;
  updated_at: string;
}

export interface CollectorHealth {
  name: string;
  status: string;
  last_run_at: string;
  message: string | null;
}

export interface SecurityOverview {
  hostname: string;
  os_version: string;
  secure_count: number;
  warning_count: number;
  critical_count: number;
  unknown_count: number;
  open_incidents_count: number;
  baselines_modified_count: number;
  active_leases_count: number;
  orphaned_permissions_count: number;
  collectors: CollectorHealth[];
  last_scan_at: string | null;
}

export type ReportFormat = "json" | "csv" | "html";

export interface ExportResult {
  path: string;
  format: ReportFormat;
  bytes_written: number;
}

export interface ManagedFirewallRule {
  id: number;
  rule_name: string;
  app_path: string;
  direction: string;
  action: string;
  status: string;
  created_at: string;
  rolled_back_at: string | null;
}

export interface SignatureCheckResult {
  path: string;
  status: "signed" | "unsigned" | "unknown";
  details: string;
}

export interface MemoryAreaInfo {
  id: string;
  name: string;
  description: string;
  risk: string;
  requires_admin: boolean;
  default_enabled: boolean;
}

export interface MemoryAutoConfig {
  enabled: boolean;
  threshold_percent: number;
  interval_minutes: number;
  areas: string[];
}

export interface MemorySnapshot {
  is_admin: boolean;
  physical_total_bytes: number;
  physical_used_bytes: number;
  physical_free_bytes: number;
  physical_percent: number;
  pagefile_total_bytes: number;
  pagefile_used_bytes: number;
  pagefile_free_bytes: number;
  pagefile_percent: number;
  system_cache_bytes: number;
  kernel_paged_bytes: number;
  kernel_nonpaged_bytes: number;
  commit_total_bytes: number;
  commit_limit_bytes: number;
  process_count: number;
  thread_count: number;
  handle_count: number;
  areas: MemoryAreaInfo[];
  auto_config: MemoryAutoConfig;
}

export interface MemoryAreaResult {
  id: string;
  name: string;
  status: string;
  detail: string;
  ntstatus: string | null;
}

export interface MemoryCleanReport {
  before_used_bytes: number;
  after_used_bytes: number;
  freed_bytes: number;
  before_percent: number;
  after_percent: number;
  duration_ms: number;
  cleaned_at: string;
  results: MemoryAreaResult[];
}
