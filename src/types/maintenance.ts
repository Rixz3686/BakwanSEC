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
