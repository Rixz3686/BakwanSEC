use crate::db::Database;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::time::Instant;

const KEY_AUTO_ENABLED: &str = "mem_auto_enabled";
const KEY_AUTO_THRESHOLD: &str = "mem_auto_threshold_pct";
const KEY_AUTO_INTERVAL: &str = "mem_auto_interval_min";
const KEY_AUTO_AREAS: &str = "mem_auto_areas";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryAreaInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub risk: String,
    pub requires_admin: bool,
    pub default_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryAutoConfig {
    pub enabled: bool,
    pub threshold_percent: u32,
    pub interval_minutes: u32,
    pub areas: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemorySnapshot {
    pub is_admin: bool,
    pub physical_total_bytes: u64,
    pub physical_used_bytes: u64,
    pub physical_free_bytes: u64,
    pub physical_percent: u32,
    pub pagefile_total_bytes: u64,
    pub pagefile_used_bytes: u64,
    pub pagefile_free_bytes: u64,
    pub pagefile_percent: u32,
    pub system_cache_bytes: u64,
    pub kernel_paged_bytes: u64,
    pub kernel_nonpaged_bytes: u64,
    pub commit_total_bytes: u64,
    pub commit_limit_bytes: u64,
    pub process_count: u32,
    pub thread_count: u32,
    pub handle_count: u32,
    pub areas: Vec<MemoryAreaInfo>,
    pub auto_config: MemoryAutoConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryAreaResult {
    pub id: String,
    pub name: String,
    pub status: String,
    pub detail: String,
    pub ntstatus: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryCleanReport {
    pub before_used_bytes: u64,
    pub after_used_bytes: u64,
    pub freed_bytes: u64,
    pub before_percent: u32,
    pub after_percent: u32,
    pub duration_ms: u64,
    pub cleaned_at: String,
    pub results: Vec<MemoryAreaResult>,
}

struct AreaSpec {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    risk: &'static str,
    requires_admin: bool,
    default_enabled: bool,
}

const AREA_SPECS: &[AreaSpec] = &[
    AreaSpec {
        id: "working_sets",
        name: "Working Sets",
        description: "Removes memory pages from process working sets and moves them to standby or modified lists.",
        risk: "low",
        requires_admin: true,
        default_enabled: true,
    },
    AreaSpec {
        id: "system_file_cache",
        name: "System File Cache",
        description: "Flushes cached file system working set pages back to standby.",
        risk: "low",
        requires_admin: true,
        default_enabled: true,
    },
    AreaSpec {
        id: "standby_list_low",
        name: "Standby List (Low Priority)",
        description: "Purges low-priority cached pages from the standby list without dropping hot cache.",
        risk: "low",
        requires_admin: true,
        default_enabled: true,
    },
    AreaSpec {
        id: "combine_memory_lists",
        name: "Combine Memory Lists",
        description: "Deduplicates identical physical memory pages across processes (Windows 10+).",
        risk: "low",
        requires_admin: true,
        default_enabled: true,
    },
    AreaSpec {
        id: "modified_page_list",
        name: "Modified Page List",
        description: "Flushes dirty modified pages to disk and moves them to the standby list.",
        risk: "medium",
        requires_admin: true,
        default_enabled: false,
    },
    AreaSpec {
        id: "standby_list",
        name: "Standby List (All)",
        description: "Purges all standby cache pages; may cause brief disk re-reads on next app launch.",
        risk: "medium",
        requires_admin: true,
        default_enabled: false,
    },
];

pub fn default_areas_catalog() -> Vec<MemoryAreaInfo> {
    AREA_SPECS
        .iter()
        .map(|s| MemoryAreaInfo {
            id: s.id.to_string(),
            name: s.name.to_string(),
            description: s.description.to_string(),
            risk: s.risk.to_string(),
            requires_admin: s.requires_admin,
            default_enabled: s.default_enabled,
        })
        .collect()
}

pub fn default_auto_config() -> MemoryAutoConfig {
    MemoryAutoConfig {
        enabled: false,
        threshold_percent: 80,
        interval_minutes: 30,
        areas: AREA_SPECS
            .iter()
            .filter(|s| s.default_enabled)
            .map(|s| s.id.to_string())
            .collect(),
    }
}

fn sanitize_areas(areas: &[String]) -> Vec<String> {
    let mut valid: Vec<String> = areas
        .iter()
        .filter(|id| AREA_SPECS.iter().any(|s| s.id == id.as_str()))
        .cloned()
        .collect();
    if valid.is_empty() {
        valid = default_auto_config().areas;
    }
    valid
}

pub fn load_auto_config(db: &Database) -> MemoryAutoConfig {
    let defaults = default_auto_config();
    let enabled = db
        .get_setting(KEY_AUTO_ENABLED)
        .ok()
        .flatten()
        .map(|v| v == "true" || v == "1")
        .unwrap_or(defaults.enabled);
    let threshold_percent = db
        .get_setting(KEY_AUTO_THRESHOLD)
        .ok()
        .flatten()
        .and_then(|v| v.parse::<u32>().ok())
        .map(|v| v.clamp(50, 95))
        .unwrap_or(defaults.threshold_percent);
    let interval_minutes = db
        .get_setting(KEY_AUTO_INTERVAL)
        .ok()
        .flatten()
        .and_then(|v| v.parse::<u32>().ok())
        .map(|v| v.clamp(0, 240))
        .unwrap_or(defaults.interval_minutes);
    let areas = db
        .get_setting(KEY_AUTO_AREAS)
        .ok()
        .flatten()
        .map(|raw| {
            let parsed: Vec<String> = raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            sanitize_areas(&parsed)
        })
        .unwrap_or(defaults.areas);

    MemoryAutoConfig {
        enabled,
        threshold_percent,
        interval_minutes,
        areas,
    }
}

pub fn save_auto_config(db: &Database, cfg: &MemoryAutoConfig) -> Result<MemoryAutoConfig, String> {
    let sanitized = MemoryAutoConfig {
        enabled: cfg.enabled,
        threshold_percent: cfg.threshold_percent.clamp(50, 95),
        interval_minutes: cfg.interval_minutes.clamp(0, 240),
        areas: sanitize_areas(&cfg.areas),
    };
    db.set_setting(
        KEY_AUTO_ENABLED,
        if sanitized.enabled { "true" } else { "false" },
    )
    .map_err(|e| e.to_string())?;
    db.set_setting(
        KEY_AUTO_THRESHOLD,
        &sanitized.threshold_percent.to_string(),
    )
    .map_err(|e| e.to_string())?;
    db.set_setting(
        KEY_AUTO_INTERVAL,
        &sanitized.interval_minutes.to_string(),
    )
    .map_err(|e| e.to_string())?;
    db.set_setting(KEY_AUTO_AREAS, &sanitized.areas.join(","))
        .map_err(|e| e.to_string())?;
    Ok(sanitized)
}

#[derive(Default)]
struct RawMemoryMetrics {
    physical_total_bytes: u64,
    physical_used_bytes: u64,
    physical_free_bytes: u64,
    physical_percent: u32,
    pagefile_total_bytes: u64,
    pagefile_used_bytes: u64,
    pagefile_free_bytes: u64,
    pagefile_percent: u32,
    system_cache_bytes: u64,
    kernel_paged_bytes: u64,
    kernel_nonpaged_bytes: u64,
    commit_total_bytes: u64,
    commit_limit_bytes: u64,
    process_count: u32,
    thread_count: u32,
    handle_count: u32,
}

#[cfg(windows)]
fn collect_memory_metrics() -> RawMemoryMetrics {
    use windows::Win32::System::ProcessStatus::{K32GetPerformanceInfo, PERFORMANCE_INFORMATION};
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    let mut metrics = RawMemoryMetrics::default();

    unsafe {
        let mut status = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        if GlobalMemoryStatusEx(&mut status).is_ok() {
            metrics.physical_total_bytes = status.ullTotalPhys;
            metrics.physical_free_bytes = status.ullAvailPhys;
            metrics.physical_used_bytes = status.ullTotalPhys.saturating_sub(status.ullAvailPhys);
            metrics.physical_percent = status.dwMemoryLoad;

            metrics.pagefile_total_bytes = status.ullTotalPageFile;
            metrics.pagefile_free_bytes = status.ullAvailPageFile;
            metrics.pagefile_used_bytes = status
                .ullTotalPageFile
                .saturating_sub(status.ullAvailPageFile);
            metrics.pagefile_percent = if status.ullTotalPageFile > 0 {
                ((metrics.pagefile_used_bytes as f64 / status.ullTotalPageFile as f64) * 100.0)
                    .round() as u32
            } else {
                0
            };
        }

        let mut perf = PERFORMANCE_INFORMATION {
            cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
            ..Default::default()
        };
        if K32GetPerformanceInfo(&mut perf, perf.cb).as_bool() {
            let page = perf.PageSize as u64;
            metrics.system_cache_bytes = (perf.SystemCache as u64).saturating_mul(page);
            metrics.kernel_paged_bytes = (perf.KernelPaged as u64).saturating_mul(page);
            metrics.kernel_nonpaged_bytes = (perf.KernelNonpaged as u64).saturating_mul(page);
            metrics.commit_total_bytes = (perf.CommitTotal as u64).saturating_mul(page);
            metrics.commit_limit_bytes = (perf.CommitLimit as u64).saturating_mul(page);
            metrics.process_count = perf.ProcessCount;
            metrics.thread_count = perf.ThreadCount;
            metrics.handle_count = perf.HandleCount;
        }
    }

    metrics
}

#[cfg(not(windows))]
fn collect_memory_metrics() -> RawMemoryMetrics {
    RawMemoryMetrics::default()
}

pub fn get_memory_snapshot(db: &Database, is_admin: bool) -> MemorySnapshot {
    let m = collect_memory_metrics();
    MemorySnapshot {
        is_admin,
        physical_total_bytes: m.physical_total_bytes,
        physical_used_bytes: m.physical_used_bytes,
        physical_free_bytes: m.physical_free_bytes,
        physical_percent: m.physical_percent,
        pagefile_total_bytes: m.pagefile_total_bytes,
        pagefile_used_bytes: m.pagefile_used_bytes,
        pagefile_free_bytes: m.pagefile_free_bytes,
        pagefile_percent: m.pagefile_percent,
        system_cache_bytes: m.system_cache_bytes,
        kernel_paged_bytes: m.kernel_paged_bytes,
        kernel_nonpaged_bytes: m.kernel_nonpaged_bytes,
        commit_total_bytes: m.commit_total_bytes,
        commit_limit_bytes: m.commit_limit_bytes,
        process_count: m.process_count,
        thread_count: m.thread_count,
        handle_count: m.handle_count,
        areas: default_areas_catalog(),
        auto_config: load_auto_config(db),
    }
}

#[cfg(windows)]
mod native_clean {
    use super::MemoryAreaResult;
    use std::ffi::c_void;
    use windows::core::{s, w, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const SYSTEM_FILE_CACHE_INFORMATION: u32 = 21;
    const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;
    const SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION: u32 = 130;

    const MEMORY_EMPTY_WORKING_SETS: u32 = 2;
    const MEMORY_FLUSH_MODIFIED_LIST: u32 = 3;
    const MEMORY_PURGE_STANDBY_LIST: u32 = 4;
    const MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST: u32 = 5;

    const STATUS_PRIVILEGE_NOT_HELD: i32 = -1073741727; // 0xC0000061

    #[repr(C)]
    #[derive(Default)]
    struct SystemFileCacheInformation {
        current_size: usize,
        peak_size: usize,
        page_fault_count: u32,
        minimum_working_set: usize,
        maximum_working_set: usize,
        current_size_including_transition_in_pages: usize,
        peak_size_including_transition_in_pages: usize,
        transition_repurpose_count: u32,
        flags: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct MemoryCombineInformationEx {
        handle: usize,
        pages_combined: usize,
        flags: u32,
    }

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    type NtSetSystemInformationFn =
        unsafe extern "system" fn(system_info_class: u32, system_info: *mut c_void, len: u32) -> i32;

    fn resolve_nt_set_system_information() -> Option<NtSetSystemInformationFn> {
        unsafe {
            let hmod = GetModuleHandleW(w!("ntdll.dll")).ok()?;
            let proc = GetProcAddress(hmod, s!("NtSetSystemInformation"))?;
            Some(std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                NtSetSystemInformationFn,
            >(proc))
        }
    }

    fn enable_privileges() {
        unsafe {
            let mut raw_token = HANDLE::default();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut raw_token,
            )
            .is_err()
            {
                return;
            }
            let token = OwnedHandle(raw_token);

            for priv_name in [
                w!("SeProfileSingleProcessPrivilege"),
                w!("SeIncreaseQuotaPrivilege"),
            ] {
                let mut luid = LUID::default();
                if LookupPrivilegeValueW(PCWSTR::null(), priv_name, &mut luid).is_ok() {
                    let tp = TOKEN_PRIVILEGES {
                        PrivilegeCount: 1,
                        Privileges: [LUID_AND_ATTRIBUTES {
                            Luid: luid,
                            Attributes: SE_PRIVILEGE_ENABLED,
                        }],
                    };
                    let _ = AdjustTokenPrivileges(token.0, false, Some(&tp), 0, None, None);
                }
            }
        }
    }

    fn format_nt_status(status: i32) -> String {
        format!("0x{:08X}", status as u32)
    }

    fn map_nt_result(id: &str, name: &str, status: i32, ok_detail: &str) -> MemoryAreaResult {
        if status >= 0 {
            MemoryAreaResult {
                id: id.to_string(),
                name: name.to_string(),
                status: "ok".to_string(),
                detail: ok_detail.to_string(),
                ntstatus: Some(format_nt_status(status)),
            }
        } else if status == STATUS_PRIVILEGE_NOT_HELD {
            MemoryAreaResult {
                id: id.to_string(),
                name: name.to_string(),
                status: "skipped".to_string(),
                detail: "Administrator privilege required (Run as Admin)".to_string(),
                ntstatus: Some(format_nt_status(status)),
            }
        } else {
            MemoryAreaResult {
                id: id.to_string(),
                name: name.to_string(),
                status: "error".to_string(),
                detail: format!("NtSetSystemInformation returned {}", format_nt_status(status)),
                ntstatus: Some(format_nt_status(status)),
            }
        }
    }

    pub fn execute_areas(area_ids: &[String]) -> Vec<MemoryAreaResult> {
        let Some(nt_set) = resolve_nt_set_system_information() else {
            return area_ids
                .iter()
                .map(|id| MemoryAreaResult {
                    id: id.clone(),
                    name: id.clone(),
                    status: "error".to_string(),
                    detail: "Failed to resolve NtSetSystemInformation in ntdll.dll".to_string(),
                    ntstatus: None,
                })
                .collect();
        };

        enable_privileges();
        let mut results = Vec::with_capacity(area_ids.len());

        for id in area_ids {
            let res = match id.as_str() {
                "working_sets" => {
                    let mut cmd = MEMORY_EMPTY_WORKING_SETS;
                    let status = unsafe {
                        nt_set(
                            SYSTEM_MEMORY_LIST_INFORMATION,
                            &mut cmd as *mut _ as *mut c_void,
                            std::mem::size_of::<u32>() as u32,
                        )
                    };
                    map_nt_result(id, "Working Sets", status, "Emptied process working sets")
                }
                "system_file_cache" => {
                    let mut info = SystemFileCacheInformation {
                        minimum_working_set: usize::MAX,
                        maximum_working_set: usize::MAX,
                        ..Default::default()
                    };
                    let status = unsafe {
                        nt_set(
                            SYSTEM_FILE_CACHE_INFORMATION,
                            &mut info as *mut _ as *mut c_void,
                            std::mem::size_of::<SystemFileCacheInformation>() as u32,
                        )
                    };
                    map_nt_result(id, "System File Cache", status, "Flushed system file cache")
                }
                "standby_list_low" => {
                    let mut cmd = MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST;
                    let status = unsafe {
                        nt_set(
                            SYSTEM_MEMORY_LIST_INFORMATION,
                            &mut cmd as *mut _ as *mut c_void,
                            std::mem::size_of::<u32>() as u32,
                        )
                    };
                    map_nt_result(
                        id,
                        "Standby List (Low Priority)",
                        status,
                        "Purged low-priority standby list",
                    )
                }
                "standby_list" => {
                    let mut cmd = MEMORY_PURGE_STANDBY_LIST;
                    let status = unsafe {
                        nt_set(
                            SYSTEM_MEMORY_LIST_INFORMATION,
                            &mut cmd as *mut _ as *mut c_void,
                            std::mem::size_of::<u32>() as u32,
                        )
                    };
                    map_nt_result(id, "Standby List (All)", status, "Purged standby list")
                }
                "modified_page_list" => {
                    let mut cmd = MEMORY_FLUSH_MODIFIED_LIST;
                    let status = unsafe {
                        nt_set(
                            SYSTEM_MEMORY_LIST_INFORMATION,
                            &mut cmd as *mut _ as *mut c_void,
                            std::mem::size_of::<u32>() as u32,
                        )
                    };
                    map_nt_result(
                        id,
                        "Modified Page List",
                        status,
                        "Flushed modified page list",
                    )
                }
                "combine_memory_lists" => {
                    let mut info = MemoryCombineInformationEx::default();
                    let status = unsafe {
                        nt_set(
                            SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION,
                            &mut info as *mut _ as *mut c_void,
                            std::mem::size_of::<MemoryCombineInformationEx>() as u32,
                        )
                    };
                    map_nt_result(
                        id,
                        "Combine Memory Lists",
                        status,
                        &format!("Combined {} memory pages", info.pages_combined),
                    )
                }
                other => MemoryAreaResult {
                    id: other.to_string(),
                    name: other.to_string(),
                    status: "skipped".to_string(),
                    detail: "Unknown memory area".to_string(),
                    ntstatus: None,
                },
            };
            results.push(res);
        }

        results
    }
}

pub fn clean_memory(area_ids: &[String], _is_admin: bool) -> MemoryCleanReport {
    let started = Instant::now();
    let selected = sanitize_areas(area_ids);
    let before = collect_memory_metrics();

    #[cfg(windows)]
    let results = native_clean::execute_areas(&selected);

    #[cfg(not(windows))]
    let results: Vec<MemoryAreaResult> = selected
        .iter()
        .map(|id| MemoryAreaResult {
            id: id.clone(),
            name: id.clone(),
            status: "skipped".to_string(),
            detail: "Supported on Windows only".to_string(),
            ntstatus: None,
        })
        .collect();

    let after = collect_memory_metrics();
    let freed_bytes = before.physical_used_bytes.saturating_sub(after.physical_used_bytes);

    MemoryCleanReport {
        before_used_bytes: before.physical_used_bytes,
        after_used_bytes: after.physical_used_bytes,
        freed_bytes,
        before_percent: before.physical_percent,
        after_percent: after.physical_percent,
        duration_ms: started.elapsed().as_millis() as u64,
        cleaned_at: Utc::now().to_rfc3339(),
        results,
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TrayMemoryStats {
    pub physical_percent: f64,
    pub pagefile_percent: f64,
    pub system_cache_percent: f64,
}

pub fn collect_tray_memory_stats() -> TrayMemoryStats {
    let m = collect_memory_metrics();
    let physical_percent = if m.physical_total_bytes > 0 {
        (m.physical_used_bytes as f64 / m.physical_total_bytes as f64) * 100.0
    } else {
        0.0
    };
    let pagefile_percent = if m.pagefile_total_bytes > 0 {
        (m.pagefile_used_bytes as f64 / m.pagefile_total_bytes as f64) * 100.0
    } else {
        0.0
    };
    let system_cache_percent = if m.physical_total_bytes > 0 {
        (m.system_cache_bytes as f64 / m.physical_total_bytes as f64) * 100.0
    } else {
        0.0
    };
    TrayMemoryStats {
        physical_percent,
        pagefile_percent,
        system_cache_percent,
    }
}

pub fn format_tray_tooltip(mem: &TrayMemoryStats, disks: &[(String, f64, u64)]) -> String {
    let mut lines = vec![
        format!("Physical memory: {:.1}%", mem.physical_percent),
        format!("Pagefile: {:.1}%", mem.pagefile_percent),
        format!("System cache: {:.1}%", mem.system_cache_percent),
    ];

    if !disks.is_empty() {
        if disks.len() <= 2 {
            for (letter, used_pct, free_gb) in disks {
                let clean = letter.trim_end_matches(['\\', '/']);
                lines.push(format!("Disk {clean}: {used_pct:.1}% ({free_gb} GB free)"));
            }
        } else {
            let parts: Vec<String> = disks
                .iter()
                .map(|(letter, used_pct, _)| {
                    let clean = letter.trim_end_matches(['\\', '/']);
                    format!("{clean} {used_pct:.0}%")
                })
                .collect();
            lines.push(format!("Disks: {}", parts.join(" | ")));
        }
    }

    let full = lines.join("\n");
    if full.chars().count() <= 127 {
        full
    } else {
        full.chars().take(127).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_areas_and_config_roundtrip_in_db() {
        let db = Database::open_in_memory().unwrap();
        let initial = load_auto_config(&db);
        assert!(!initial.enabled);
        assert_eq!(initial.threshold_percent, 80);
        assert_eq!(initial.interval_minutes, 30);

        let saved = save_auto_config(
            &db,
            &MemoryAutoConfig {
                enabled: true,
                threshold_percent: 120,
                interval_minutes: 999,
                areas: vec!["working_sets".to_string(), "invalid_area".to_string()],
            },
        )
        .unwrap();

        assert!(saved.enabled);
        assert_eq!(saved.threshold_percent, 95);
        assert_eq!(saved.interval_minutes, 240);
        assert_eq!(saved.areas, vec!["working_sets".to_string()]);

        let loaded = load_auto_config(&db);
        assert_eq!(loaded, saved);
    }

    #[test]
    fn snapshot_returns_valid_catalog() {
        let db = Database::open_in_memory().unwrap();
        let snap = get_memory_snapshot(&db, false);
        assert_eq!(snap.areas.len(), 6);
        assert!(snap.areas.iter().any(|a| a.id == "working_sets"));
        assert!(snap.areas.iter().any(|a| a.id == "standby_list_low"));
    }

    #[test]
    fn tray_tooltip_formats_memory_and_disks_within_windows_limit() {
        let mem = TrayMemoryStats {
            physical_percent: 28.409,
            pagefile_percent: 75.857,
            system_cache_percent: 8.616,
        };
        let single = format_tray_tooltip(&mem, &[("C:\\".to_string(), 64.2, 180)]);
        assert!(single.contains("Physical memory: 28.4%"));
        assert!(single.contains("Pagefile: 75.9%"));
        assert!(single.contains("System cache: 8.6%"));
        assert!(single.contains("Disk C:: 64.2% (180 GB free)"));
        assert!(single.chars().count() <= 127);

        let multi = format_tray_tooltip(
            &mem,
            &[
                ("C:\\".to_string(), 64.2, 180),
                ("D:\\".to_string(), 41.0, 500),
                ("E:\\".to_string(), 82.7, 90),
            ],
        );
        assert!(multi.contains("Disks: C: 64% | D: 41% | E: 83%"));
        assert!(multi.chars().count() <= 127);
    }
}
