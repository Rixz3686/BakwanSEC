use crate::collectors::run_hidden_cmd as run_cmd;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use sysinfo::Disks;

const MAX_SCAN_FILES_PER_DIR: usize = 25_000;
const MAX_ESTIMATE_FILES_PER_TASK: usize = 3_000;
const MAX_ESTIMATE_MS_PER_TASK: u64 = 150;
const MAX_PROJECT_SCAN_DEPTH: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveInfo {
    pub letter: String,
    pub label: String,
    pub free_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanTaskInfo {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub risk: String,
    pub requires_admin: bool,
    pub estimated_bytes: Option<u64>,
    pub available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepCleanOverview {
    pub drives: Vec<DriveInfo>,
    pub tasks: Vec<CleanTaskInfo>,
    pub is_admin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectCacheEntry {
    pub path: String,
    pub cache_type: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanTaskResult {
    pub task_id: String,
    pub status: String,
    pub detail: String,
    pub freed_bytes: u64,
    pub duration_ms: u64,
    pub logs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepCleanRunReport {
    pub total_freed_bytes: u64,
    pub results: Vec<CleanTaskResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepCleanProgressEvent {
    pub current_index: usize,
    pub total_tasks: usize,
    pub current_task_id: String,
    pub phase: String,
    pub completed_result: Option<CleanTaskResult>,
    pub total_freed_bytes: u64,
}

struct TaskSpec {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    description: &'static str,
    risk: &'static str,
    requires_admin: bool,
}

const TASK_SPECS: &[TaskSpec] = &[
    TaskSpec {
        id: "temp",
        name: "User & Windows TEMP",
        category: "Quick",
        description: "%TEMP%, %LOCALAPPDATA%\\Temp, dan C:\\Windows\\Temp",
        risk: "Low",
        requires_admin: false,
    },
    TaskSpec {
        id: "dumps",
        name: "Crash Dumps & Error Reporting (WER)",
        category: "Quick",
        description: "CrashDumps, Minidump, MEMORY.DMP, serta WER ReportArchive & ReportQueue",
        risk: "Low",
        requires_admin: true,
    },
    TaskSpec {
        id: "logs",
        name: "Windows Logs (CBS, DISM, Panther)",
        category: "Quick",
        description: "File .log lama di Windows\\Logs\\CBS, DISM, dan Panther",
        risk: "Low",
        requires_admin: true,
    },
    TaskSpec {
        id: "browser",
        name: "Browser Cache (Chrome, Edge, Brave, Firefox)",
        category: "Quick",
        description: "Semua profil: folder Cache, Code Cache, GPUCache, cache2 (cookie & login aman)",
        risk: "Low",
        requires_admin: false,
    },
    TaskSpec {
        id: "store",
        name: "Microsoft Store LocalCache",
        category: "Quick",
        description: "Cache lokal aplikasi Microsoft Store",
        risk: "Low",
        requires_admin: false,
    },
    TaskSpec {
        id: "dns",
        name: "Flush DNS Cache",
        category: "Quick",
        description: "Membersihkan cache resolusi DNS (ipconfig /flushdns)",
        risk: "Low",
        requires_admin: false,
    },
    TaskSpec {
        id: "recycle",
        name: "Empty Recycle Bin",
        category: "Quick",
        description: "Mengosongkan Recycle Bin di semua drive",
        risk: "Medium",
        requires_admin: false,
    },
    TaskSpec {
        id: "prefetch",
        name: "Windows Prefetch",
        category: "Deep",
        description: "C:\\Windows\\Prefetch (akan dibuat ulang otomatis)",
        risk: "Low",
        requires_admin: true,
    },
    TaskSpec {
        id: "winupdate",
        name: "Windows Update & Delivery Opt.",
        category: "Deep",
        description: "Stop wuauserv, bits, dosvc; bersihkan SoftwareDistribution\\Download & DeliveryOptimization",
        risk: "Medium",
        requires_admin: true,
    },
    TaskSpec {
        id: "sysfiles",
        name: "Windows System & Upgrade Leftovers",
        category: "Deep",
        description: "LiveKernelReports, Downloaded Program Files, Defender scan history, dan folder sisa upgrade ($Windows.~BT / ~WS)",
        risk: "Medium",
        requires_admin: true,
    },
    TaskSpec {
        id: "vss",
        name: "Volume Shadow Copies (VSS)",
        category: "Deep",
        description: "Hapus semua Shadow Copies / Restore Points via vssadmin (bebaskan ruang System Volume Information)",
        risk: "High",
        requires_admin: true,
    },
    TaskSpec {
        id: "dism",
        name: "DISM Component Store Cleanup",
        category: "Deep",
        description: "DISM /Online /Cleanup-Image /StartComponentCleanup /ResetBase",
        risk: "High",
        requires_admin: true,
    },
    TaskSpec {
        id: "dev_js",
        name: "Node.js / JS Cache (npm, pnpm, Yarn, Bun)",
        category: "Dev",
        description: "npm-cache, .npm\\_cacache, pnpm-cache + pnpm store prune, Yarn Cache, Bun cache",
        risk: "Low",
        requires_admin: false,
    },
    TaskSpec {
        id: "dev_project_cache",
        name: "Project Build & Cache Cleaner (Multi-Lang)",
        category: "Dev",
        description: "Auto-Detect atau scan manual cache per-project: Node, Flutter/Dart, Rust, Python, Gradle/Maven, .NET, PHP, CMake",
        risk: "Low",
        requires_admin: false,
    },
    TaskSpec {
        id: "dev_cargo",
        name: "Rust / Cargo Cache",
        category: "Dev",
        description: "CARGO_HOME (default ~/.cargo): registry\\cache, registry\\src, git\\checkouts, git\\db",
        risk: "Low",
        requires_admin: false,
    },
    TaskSpec {
        id: "dev_python",
        name: "Python Cache (pip, uv, Poetry, Conda)",
        category: "Dev",
        description: "pip Cache, uv cache, Poetry Cache, dan folder pkgs Conda/Miniconda/Anaconda",
        risk: "Low",
        requires_admin: false,
    },
    TaskSpec {
        id: "dev_jvm",
        name: "Java / Android Cache (Gradle & Maven)",
        category: "Dev",
        description: "GRADLE_USER_HOME\\caches (default ~/.gradle\\caches) dan ~/.m2\\repository",
        risk: "Medium",
        requires_admin: false,
    },
    TaskSpec {
        id: "dev_go",
        name: "Go Build & Module Cache",
        category: "Dev",
        description: "GOCACHE (default LocalAppData\\go-build) dan GOPATH\\pkg\\mod\\cache",
        risk: "Low",
        requires_admin: false,
    },
    TaskSpec {
        id: "dev_dotnet",
        name: ".NET / NuGet Cache",
        category: "Dev",
        description: "NuGet v3-cache, plugins-cache, dan ~/.nuget\\packages",
        risk: "Low",
        requires_admin: false,
    },
    TaskSpec {
        id: "dev_other",
        name: "Composer, Pub (Dart/Flutter) & Gem Cache",
        category: "Dev",
        description: "LocalAppData\\Composer, LocalAppData\\Pub\\Cache, dan ~/.gem\\cache",
        risk: "Low",
        requires_admin: false,
    },
    TaskSpec {
        id: "gpu_shader",
        name: "GPU Shader Cache (DirectX / NVIDIA / AMD / Intel)",
        category: "Dev",
        description: "D3DSCache, NVIDIA DXCache/GLCache, AMD DxCache, Intel ShaderCache (game/app akan recompile shader saat dibuka)",
        risk: "Low",
        requires_admin: false,
    },
];

fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn windir() -> PathBuf {
    env_path("WINDIR").unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

fn localappdata() -> Option<PathBuf> {
    env_path("LOCALAPPDATA")
}

fn userprofile() -> Option<PathBuf> {
    env_path("USERPROFILE")
}

fn programdata() -> PathBuf {
    env_path("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

fn dedup_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in paths {
        let key = p.to_string_lossy().to_lowercase();
        if seen.insert(key) {
            out.push(p);
        }
    }
    out
}

fn browser_cache_dirs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Some(local) = localappdata() else {
        return out;
    };
    let appdata = env_path("APPDATA");

    let mut chromium_roots = vec![
        local.join(r"Google\Chrome\User Data"),
        local.join(r"Microsoft\Edge\User Data"),
        local.join(r"BraveSoftware\Brave-Browser\User Data"),
        local.join(r"Vivaldi\User Data"),
        local.join(r"Chromium\User Data"),
    ];
    if let Some(ref a) = appdata {
        chromium_roots.push(a.join(r"Opera Software\Opera Stable"));
        chromium_roots.push(a.join(r"Opera Software\Opera GX Stable"));
    }

    for ud in chromium_roots {
        if !ud.is_dir() {
            continue;
        }
        out.push(ud.join("GrShaderCache"));
        out.push(ud.join("ShaderCache"));
        out.push(ud.join("GraphiteDawnCache"));
        if let Ok(entries) = fs::read_dir(&ud) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if (name == "Default" || name.starts_with("Profile ") || name == "Guest Profile")
                    && entry.path().is_dir()
                {
                    let p = entry.path();
                    out.push(p.join("Cache"));
                    out.push(p.join("Code Cache"));
                    out.push(p.join("GPUCache"));
                    out.push(p.join("DawnCache"));
                    out.push(p.join("DawnGraphiteCache"));
                    out.push(p.join(r"Service Worker\CacheStorage"));
                }
            }
        }
    }

    let mut gecko_roots = vec![local.join(r"Mozilla\Firefox\Profiles")];
    if let Some(ref a) = appdata {
        gecko_roots.push(a.join(r"zen\Profiles"));
    }
    for root in gecko_roots {
        if let Ok(entries) = fs::read_dir(&root) {
            for entry in entries.flatten() {
                if entry.path().is_dir() {
                    out.push(entry.path().join("cache2"));
                }
            }
        }
    }
    dedup_paths(out)
}

fn task_target_dirs(task_id: &str) -> Vec<PathBuf> {
    let win = windir();
    let pdata = programdata();
    match task_id {
        "temp" => {
            let mut v = Vec::new();
            if let Some(t) = env_path("TEMP") {
                v.push(t);
            }
            if let Some(l) = localappdata() {
                v.push(l.join("Temp"));
                v.push(l.join(r"Microsoft\Windows\INetCache"));
            }
            if let Some(u) = userprofile() {
                v.push(u.join(r"AppData\LocalLow\Temp"));
            }
            v.push(win.join("Temp"));
            dedup_paths(v)
        }
        "gpu_shader" => {
            let mut v = Vec::new();
            if let Some(l) = localappdata() {
                v.push(l.join("D3DSCache"));
                v.push(l.join(r"NVIDIA\DXCache"));
                v.push(l.join(r"NVIDIA\GLCache"));
                v.push(l.join(r"AMD\DxCache"));
                v.push(l.join(r"Intel\ShaderCache"));
            }
            dedup_paths(v)
        }
        "prefetch" => vec![win.join("Prefetch")],
        "winupdate" => vec![
            win.join(r"SoftwareDistribution\Download"),
            win.join(r"SoftwareDistribution\DeliveryOptimization"),
            pdata.join(r"Microsoft\Windows\DeliveryOptimization\Cache"),
        ],
        "dumps" => {
            let mut v = vec![
                win.join("Minidump"),
                pdata.join(r"Microsoft\Windows\WER\ReportArchive"),
                pdata.join(r"Microsoft\Windows\WER\ReportQueue"),
            ];
            if let Some(l) = localappdata() {
                v.push(l.join("CrashDumps"));
                v.push(l.join(r"Microsoft\Windows\WER\ReportArchive"));
                v.push(l.join(r"Microsoft\Windows\WER\ReportQueue"));
            }
            v
        }
        "logs" => vec![
            win.join(r"Logs\CBS"),
            win.join(r"Logs\DISM"),
            win.join("Panther"),
        ],
        "browser" => browser_cache_dirs(),
        "store" => localappdata()
            .map(|l| vec![l.join(r"Packages\Microsoft.WindowsStore_8wekyb3d8bbwe\LocalCache")])
            .unwrap_or_default(),
        "sysfiles" => vec![
            win.join("Downloaded Program Files"),
            win.join("LiveKernelReports"),
            pdata.join(r"Microsoft\Windows Defender\Scans\History\Results"),
            PathBuf::from(r"C:\$Windows.~BT"),
            PathBuf::from(r"C:\$Windows.~WS"),
        ],
        "dev_js" => {
            let mut v = Vec::new();
            if let Some(l) = localappdata() {
                v.push(l.join("npm-cache"));
                v.push(l.join("pnpm-cache"));
                v.push(l.join(r"Yarn\Cache"));
                v.push(l.join(r"Yarn\Berry\cache"));
            }
            if let Some(a) = env_path("APPDATA") {
                v.push(a.join("npm-cache"));
            }
            if let Some(u) = userprofile() {
                v.push(u.join(r".npm\_cacache"));
                v.push(u.join(r".npm\_logs"));
                v.push(u.join(r".yarn\cache"));
                v.push(u.join(r".bun\install\cache"));
            }
            dedup_paths(v)
        }
        "dev_cargo" => {
            let base = env_path("CARGO_HOME")
                .or_else(|| userprofile().map(|u| u.join(".cargo")));
            match base {
                Some(b) => vec![
                    b.join(r"registry\cache"),
                    b.join(r"registry\src"),
                    b.join(r"git\checkouts"),
                    b.join(r"git\db"),
                ],
                None => Vec::new(),
            }
        }
        "dev_python" => {
            let mut v = Vec::new();
            if let Some(l) = localappdata() {
                v.push(l.join(r"pip\Cache"));
                v.push(l.join(r"uv\cache"));
                v.push(l.join(r"pypoetry\Cache"));
            }
            if let Some(u) = userprofile() {
                v.push(u.join(r".conda\pkgs"));
                v.push(u.join(r"miniconda3\pkgs"));
                v.push(u.join(r"anaconda3\pkgs"));
            }
            v
        }
        "dev_jvm" => {
            let mut v = Vec::new();
            let gradle = env_path("GRADLE_USER_HOME")
                .or_else(|| userprofile().map(|u| u.join(".gradle")));
            if let Some(g) = gradle {
                v.push(g.join("caches"));
            }
            if let Some(u) = userprofile() {
                v.push(u.join(r".m2\repository"));
            }
            v
        }
        "dev_go" => {
            let mut v = Vec::new();
            if let Some(gc) = env_path("GOCACHE").or_else(|| localappdata().map(|l| l.join("go-build"))) {
                v.push(gc);
            }
            if let Some(gp) = env_path("GOPATH").or_else(|| userprofile().map(|u| u.join("go"))) {
                v.push(gp.join(r"pkg\mod\cache"));
            }
            dedup_paths(v)
        }
        "dev_dotnet" => {
            let mut v = Vec::new();
            if let Some(l) = localappdata() {
                v.push(l.join(r"NuGet\v3-cache"));
                v.push(l.join(r"NuGet\plugins-cache"));
            }
            if let Some(u) = userprofile() {
                v.push(u.join(r".nuget\packages"));
            }
            v
        }
        "dev_other" => {
            let mut v = Vec::new();
            if let Some(l) = localappdata() {
                v.push(l.join("Composer"));
                v.push(l.join(r"Pub\Cache"));
            }
            if let Some(a) = env_path("APPDATA") {
                v.push(a.join(r"Code\Cache"));
                v.push(a.join(r"Code\CachedData"));
                v.push(a.join(r"Code\GPUCache"));
                v.push(a.join(r"Cursor\Cache"));
                v.push(a.join(r"Cursor\CachedData"));
                v.push(a.join(r"Cursor\GPUCache"));
            }
            if let Some(u) = userprofile() {
                v.push(u.join(r".gem\cache"));
            }
            dedup_paths(v)
        }
        _ => Vec::new(),
    }
}

fn dir_size_capped(path: &Path, remaining: &mut usize) -> u64 {
    if *remaining == 0 || !path.exists() {
        return 0;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        *remaining = remaining.saturating_sub(1);
        return meta.len();
    }
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            if *remaining == 0 {
                break;
            }
            total = total.saturating_add(dir_size_capped(&entry.path(), remaining));
        }
    }
    total
}

fn dir_size_bounded(path: &Path, remaining: &mut usize, deadline: Instant) -> u64 {
    if *remaining == 0 || Instant::now() >= deadline || !path.exists() {
        return 0;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        *remaining = remaining.saturating_sub(1);
        return meta.len();
    }
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            if *remaining == 0 || Instant::now() >= deadline {
                break;
            }
            total = total.saturating_add(dir_size_bounded(&entry.path(), remaining, deadline));
        }
    }
    total
}

fn estimate_task_bytes(task_id: &str, estimate_sizes: bool) -> (Option<u64>, bool) {
    if matches!(task_id, "dns" | "recycle" | "vss" | "dism") {
        return (None, true);
    }
    let dirs = task_target_dirs(task_id);
    if !estimate_sizes {
        let any_exists = dirs.iter().any(|d| d.exists())
            || (task_id == "dumps" && windir().join("MEMORY.DMP").is_file());
        return (None, any_exists);
    }
    let deadline = Instant::now() + Duration::from_millis(MAX_ESTIMATE_MS_PER_TASK);
    let mut cap = MAX_ESTIMATE_FILES_PER_TASK;
    let mut any_exists = false;
    let mut total = 0u64;
    for dir in &dirs {
        if Instant::now() >= deadline || cap == 0 {
            break;
        }
        if dir.exists() {
            any_exists = true;
            if task_id == "logs" {
                if let Ok(entries) = fs::read_dir(dir) {
                    for e in entries.flatten() {
                        if Instant::now() >= deadline {
                            break;
                        }
                        let p = e.path();
                        if p.is_file()
                            && p.extension()
                                .and_then(|s| s.to_str())
                                .is_some_and(|ext| ext.eq_ignore_ascii_case("log"))
                        {
                            total = total.saturating_add(e.metadata().map(|m| m.len()).unwrap_or(0));
                        }
                    }
                }
            } else {
                total = total.saturating_add(dir_size_bounded(dir, &mut cap, deadline));
            }
        }
    }
    if task_id == "dumps" {
        let mem = windir().join("MEMORY.DMP");
        if let Ok(m) = fs::metadata(&mem) {
            any_exists = true;
            total = total.saturating_add(m.len());
        }
    }
    (Some(total), any_exists)
}

pub fn get_deep_clean_overview(is_admin: bool, estimate_sizes: bool) -> DeepCleanOverview {
    let disks = Disks::new_with_refreshed_list();
    let drives = disks
        .list()
        .iter()
        .map(|d| DriveInfo {
            letter: d.mount_point().to_string_lossy().to_string(),
            label: d.name().to_string_lossy().to_string(),
            free_bytes: d.available_space(),
            total_bytes: d.total_space(),
        })
        .collect();

    let tasks = TASK_SPECS
        .par_iter()
        .map(|spec| {
            let (estimated_bytes, available) = estimate_task_bytes(spec.id, estimate_sizes);
            CleanTaskInfo {
                id: spec.id.to_string(),
                name: spec.name.to_string(),
                category: spec.category.to_string(),
                description: spec.description.to_string(),
                risk: spec.risk.to_string(),
                requires_admin: spec.requires_admin,
                estimated_bytes,
                available,
            }
        })
        .collect();

    DeepCleanOverview {
        drives,
        tasks,
        is_admin,
    }
}

#[allow(clippy::permissions_set_readonly_false)] // Clears Windows FILE_ATTRIBUTE_READONLY before deleting cache files.
fn clear_readonly_attr(p: &Path, meta: &fs::Metadata) -> bool {
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        return fs::set_permissions(p, perms).is_ok();
    }
    false
}

fn clear_readonly_and_remove_file(p: &Path) -> bool {
    if fs::remove_file(p).is_ok() {
        return true;
    }
    if let Ok(meta) = fs::symlink_metadata(p) {
        if clear_readonly_attr(p, &meta) {
            return fs::remove_file(p).is_ok();
        }
    }
    false
}

fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    false
}

/// Recursively deletes `path`, clearing read-only attributes and skipping locked entries without aborting siblings.
fn remove_tree_best_effort(path: &Path) -> (u64, usize, usize) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (0, 0, 1);
    };
    if is_symlink_or_reparse_point(&meta) {
        if fs::remove_dir(path).or_else(|_| fs::remove_file(path)).is_ok() {
            return (0, 1, 0);
        }
        return (0, 0, 1);
    }
    if !meta.is_dir() {
        let sz = meta.len();
        return if clear_readonly_and_remove_file(path) {
            (sz, 1, 0)
        } else {
            (0, 0, 1)
        };
    }

    let Ok(entries) = fs::read_dir(path) else {
        return (0, 0, 1);
    };

    let mut freed = 0u64;
    let mut removed = 0usize;
    let mut skipped = 0usize;

    for entry in entries.flatten() {
        let (f, r, s) = remove_tree_best_effort(&entry.path());
        freed = freed.saturating_add(f);
        removed += r;
        skipped += s;
    }

    if fs::remove_dir(path).is_err() && clear_readonly_attr(path, &meta) {
        let _ = fs::remove_dir(path);
    }

    (freed, removed, skipped)
}

/// Removes children of `dir` without deleting `dir` itself; locked entries are skipped individually.
pub fn clean_dir_contents(dir: &Path, logs: &mut Vec<String>) -> u64 {
    if !dir.exists() {
        logs.push(format!("[SKIP] {} not found", dir.display()));
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        logs.push(format!("[SKIP] {} unreadable", dir.display()));
        return 0;
    };

    let mut freed = 0u64;
    let mut removed = 0usize;
    let mut skipped = 0usize;

    for entry in entries.flatten() {
        let (f, r, s) = remove_tree_best_effort(&entry.path());
        freed = freed.saturating_add(f);
        removed += r;
        skipped += s;
    }

    let mb = freed as f64 / (1024.0 * 1024.0);
    logs.push(format!(
        "[OK] {} -> {} removed (~{mb:.2} MB), {} skipped",
        dir.display(),
        removed,
        skipped
    ));
    freed
}

fn is_service_running(name: &str) -> bool {
    run_cmd("sc", &["query", name])
        .map(|(_, out)| out.contains("RUNNING"))
        .unwrap_or(false)
}

pub fn is_safe_project_root(raw_path: &str) -> bool {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return false;
    }
    let path = Path::new(trimmed);
    if !path.is_dir() {
        return false;
    }
    let norm = fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_lowercase();

    // Reject bare drive roots like `c:` or `c:\`.
    if norm.len() <= 2 && norm.ends_with(':') {
        return false;
    }

    let blocked_exact = [
        r"c:\users",
        r"c:\windows",
        r"c:\program files",
        r"c:\program files (x86)",
        r"c:\programdata",
        r"c:\recovery",
        r"c:\system volume information",
    ];
    if blocked_exact.contains(&norm.as_str()) {
        return false;
    }

    let blocked_prefixes = [
        r"c:\windows\",
        r"c:\program files\",
        r"c:\program files (x86)\",
        r"c:\programdata\",
        r"c:\recovery\",
        r"c:\system volume information\",
    ];
    !blocked_prefixes.iter().any(|p| norm.starts_with(p))
}

fn is_unambiguous_cache_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "node_modules"
            | ".dart_tool"
            | ".gradle"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".next"
            | ".nuxt"
            | ".turbo"
            | ".parcel-cache"
            | ".svelte-kit"
            | ".vite"
            | ".angular"
            | ".astro"
            | ".output"
            | ".nx"
            | "cmake-build-debug"
            | "cmake-build-release"
            | "cmake-build-relwithdebinfo"
            | "cmake-build-minsizerel"
    )
}

fn has_dotnet_project(dir: &Path) -> bool {
    fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| {
            let p = e.path();
            p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("csproj")
                            || ext.eq_ignore_ascii_case("fsproj")
                            || ext.eq_ignore_ascii_case("vbproj")
                    })
        })
}

pub fn is_safe_project_cache_path(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    if !is_safe_project_root(&parent.to_string_lossy()) {
        return false;
    }
    let Some(leaf) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if is_unambiguous_cache_name(leaf) {
        return true;
    }
    match leaf.to_ascii_lowercase().as_str() {
        "ephemeral" => parent
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|p| p.eq_ignore_ascii_case("flutter")),
        "build" => [
            "pubspec.yaml",
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
        ]
        .iter()
        .any(|m| parent.join(m).is_file()),
        "target" => parent.join("Cargo.toml").is_file() || parent.join("pom.xml").is_file(),
        "vendor" => parent.join("composer.json").is_file(),
        "bin" | "obj" => has_dotnet_project(parent),
        _ => false,
    }
}

fn cache_label(leaf: &str) -> &'static str {
    match leaf.to_ascii_lowercase().as_str() {
        "node_modules" => "Node.js",
        "target" => "Rust / Maven",
        "build" | ".dart_tool" | "ephemeral" => "Flutter / Gradle",
        ".gradle" => "Gradle",
        "vendor" => "PHP Composer",
        "bin" | "obj" => ".NET",
        "__pycache__" | ".pytest_cache" | ".mypy_cache" | ".ruff_cache" => "Python",
        ".next"
        | ".nuxt"
        | ".turbo"
        | ".parcel-cache"
        | ".svelte-kit"
        | ".vite"
        | ".angular"
        | ".astro"
        | ".output"
        | ".nx" => {
            "JS Build"
        }
        _ => "CMake / Cache",
    }
}

fn walk_project_caches(
    dir: &Path,
    depth: usize,
    seen: &mut HashSet<String>,
    out: &mut Vec<ProjectCacheEntry>,
) {
    if depth > MAX_PROJECT_SCAN_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if matches!(
            name.to_ascii_lowercase().as_str(),
            ".git"
                | "appdata"
                | "windows"
                | "program files"
                | "program files (x86)"
                | "programdata"
                | "system volume information"
        ) {
            continue;
        }
        if is_safe_project_cache_path(&p) {
            let key = p.to_string_lossy().to_lowercase();
            if seen.insert(key) {
                let mut cap = MAX_SCAN_FILES_PER_DIR;
                let size_bytes = dir_size_capped(&p, &mut cap);
                out.push(ProjectCacheEntry {
                    path: p.to_string_lossy().to_string(),
                    cache_type: cache_label(&name).to_string(),
                    size_bytes,
                });
            }
            // Do not descend into matched dependency/cache trees like node_modules.
            continue;
        }
        walk_project_caches(&p, depth + 1, seen, out);
    }
}

pub fn scan_project_caches(roots: &[String]) -> Vec<ProjectCacheEntry> {
    let valid_roots: Vec<PathBuf> = roots
        .iter()
        .filter(|raw| is_safe_project_root(raw))
        .map(|raw| PathBuf::from(raw.trim()))
        .collect();

    let raw_entries: Vec<ProjectCacheEntry> = valid_roots
        .par_iter()
        .flat_map(|p| {
            let mut seen = HashSet::new();
            let mut local = Vec::new();
            walk_project_caches(p, 0, &mut seen, &mut local);
            local
        })
        .collect();

    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw_entries.len());
    for entry in raw_entries {
        if seen.insert(entry.path.to_lowercase()) {
            out.push(entry);
        }
    }
    out.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
    });
    out
}

pub fn auto_detect_project_caches() -> Vec<ProjectCacheEntry> {
    let mut roots: Vec<String> = Vec::new();
    if let Some(up) = userprofile() {
        if let Ok(entries) = fs::read_dir(&up) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name.starts_with('.')
                    || matches!(
                        name.as_str(),
                        "appdata"
                            | "application data"
                            | "local settings"
                            | "contacts"
                            | "searches"
                            | "saved games"
                            | "links"
                            | "favorites"
                            | "cookies"
                            | "nethood"
                            | "printhood"
                            | "recent"
                            | "sendto"
                            | "start menu"
                            | "templates"
                            | "my documents"
                    )
                {
                    continue;
                }
                roots.push(p.to_string_lossy().to_string());
            }
        }
    }
    let disks = Disks::new_with_refreshed_list();
    for d in disks.list() {
        let mount = d.mount_point();
        if let Ok(entries) = fs::read_dir(mount) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name.starts_with('$')
                    || name.starts_with('.')
                    || matches!(
                        name.as_str(),
                        "windows"
                            | "program files"
                            | "program files (x86)"
                            | "programdata"
                            | "users"
                            | "recovery"
                            | "system volume information"
                            | "perflogs"
                            | "msocache"
                            | "intel"
                            | "amd"
                            | "nvidia"
                            | "windowsapps"
                            | "xboxgames"
                            | "wpsystem"
                            | "steamlibrary"
                    )
                {
                    continue;
                }
                roots.push(p.to_string_lossy().to_string());
            }
        }
    }
    scan_project_caches(&roots)
}

fn execute_single_task(task_id: &str, is_admin: bool) -> CleanTaskResult {
    let started = Instant::now();
    let mut logs = Vec::new();
    let mut freed = 0u64;
    let mut status = "ok".to_string();
    let detail;

    match task_id {
        "temp" | "prefetch" | "browser" | "store" | "sysfiles" | "gpu_shader" | "dev_cargo"
        | "dev_python" | "dev_jvm" | "dev_go" | "dev_dotnet" | "dev_other" => {
            for dir in task_target_dirs(task_id) {
                freed = freed.saturating_add(clean_dir_contents(&dir, &mut logs));
            }
            detail = format!("Cleaned {} directory targets", task_target_dirs(task_id).len());
        }
        "dev_js" => {
            for dir in task_target_dirs("dev_js") {
                freed = freed.saturating_add(clean_dir_contents(&dir, &mut logs));
            }
            if let Ok((code, out)) = run_cmd("pnpm", &["store", "prune"]) {
                logs.push(format!("[CMD] pnpm store prune (exit {code})"));
                if !out.is_empty() {
                    logs.push(out);
                }
            } else {
                logs.push("[SKIP] pnpm not found in PATH".to_string());
            }
            detail = "JS caches cleaned".to_string();
        }
        "winupdate" => {
            if !is_admin {
                status = "warn".to_string();
                detail = "Administrator privileges required for Windows Update services".to_string();
                logs.push(format!("[WARN] {detail}"));
            } else {
                let svcs = ["wuauserv", "bits", "dosvc"];
                let mut stopped = Vec::new();
                for svc in svcs {
                    if is_service_running(svc) {
                        logs.push(format!("[SVC] Stopping {svc}..."));
                        let _ = run_cmd("net", &["stop", svc]);
                        stopped.push(svc);
                    }
                }
                for dir in task_target_dirs("winupdate") {
                    freed = freed.saturating_add(clean_dir_contents(&dir, &mut logs));
                }
                for svc in stopped {
                    logs.push(format!("[SVC] Starting {svc}..."));
                    let _ = run_cmd("net", &["start", svc]);
                }
                detail = "Windows Update & Delivery Optimization cache cleaned".to_string();
            }
        }
        "dumps" => {
            for dir in task_target_dirs("dumps") {
                freed = freed.saturating_add(clean_dir_contents(&dir, &mut logs));
            }
            let mem = windir().join("MEMORY.DMP");
            if mem.is_file() {
                let sz = fs::metadata(&mem).map(|m| m.len()).unwrap_or(0);
                if fs::remove_file(&mem).is_ok() {
                    freed = freed.saturating_add(sz);
                    logs.push(format!("[OK] {} removed", mem.display()));
                } else {
                    logs.push(format!("[SKIP] {} locked", mem.display()));
                }
            }
            detail = "Crash dumps & WER archives cleaned".to_string();
        }
        "logs" => {
            for dir in task_target_dirs("logs") {
                if !dir.is_dir() {
                    logs.push(format!("[SKIP] {} not found", dir.display()));
                    continue;
                }
                let mut deleted = 0usize;
                let mut skipped = 0usize;
                let mut dir_freed = 0u64;
                if let Ok(entries) = fs::read_dir(&dir) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.is_file()
                            && p.extension()
                                .and_then(|s| s.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("log"))
                        {
                            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                            if fs::remove_file(&p).is_ok() {
                                deleted += 1;
                                dir_freed = dir_freed.saturating_add(sz);
                            } else {
                                skipped += 1;
                            }
                        }
                    }
                }
                freed = freed.saturating_add(dir_freed);
                logs.push(format!(
                    "[OK] {} (*.log) -> {} removed, {} skipped",
                    dir.display(),
                    deleted,
                    skipped
                ));
            }
            detail = "CBS, DISM, and Panther logs cleaned".to_string();
        }
        "dns" => match run_cmd("ipconfig", &["/flushdns"]) {
            Ok((code, out)) => {
                for line in out.lines().filter(|l| !l.trim().is_empty()) {
                    logs.push(format!("[CMD] {}", line.trim()));
                }
                if code != 0 {
                    status = "warn".to_string();
                    detail = format!("ipconfig exited with code {code}");
                } else {
                    detail = "DNS resolver cache flushed".to_string();
                }
            }
            Err(e) => {
                status = "error".to_string();
                detail = e.clone();
                logs.push(format!("[ERROR] {e}"));
            }
        },
        "recycle" => match empty_recycle_bin_native() {
            Ok(true) => {
                logs.push("[OK] Recycle Bin emptied".to_string());
                detail = "Recycle Bin emptied".to_string();
            }
            Ok(false) => {
                logs.push("[OK] Recycle Bin is already empty".to_string());
                detail = "Recycle Bin is already empty".to_string();
            }
            Err(e) => {
                status = "warn".to_string();
                detail = e.clone();
                logs.push(format!("[WARN] {e}"));
            }
        },
        "vss" => {
            if !is_admin {
                status = "warn".to_string();
                detail = "Administrator privileges required for vssadmin".to_string();
                logs.push(format!("[WARN] {detail}"));
            } else {
                match run_cmd("vssadmin", &["delete", "shadows", "/all", "/quiet"]) {
                    Ok((code, out)) => {
                        for line in out.lines().filter(|l| !l.trim().is_empty()) {
                            logs.push(format!("  {}", line.trim()));
                        }
                        if out.contains("No items found") || code == 0 {
                            detail = "Shadow copies processed".to_string();
                        } else {
                            status = "warn".to_string();
                            detail = format!("vssadmin exited with code {code}");
                        }
                    }
                    Err(e) => {
                        status = "error".to_string();
                        detail = e;
                    }
                }
            }
        }
        "dism" => {
            if !is_admin {
                status = "warn".to_string();
                detail = "Administrator privileges required for DISM".to_string();
                logs.push(format!("[WARN] {detail}"));
            } else {
                match run_cmd(
                    "DISM",
                    &[
                        "/Online",
                        "/Cleanup-Image",
                        "/StartComponentCleanup",
                        "/ResetBase",
                    ],
                ) {
                    Ok((code, out)) => {
                        for line in filter_dism_output(&out) {
                            logs.push(format!("  {line}"));
                        }
                        if code != 0 {
                            status = "warn".to_string();
                            detail = format!("DISM exited with code {code}");
                        } else {
                            detail = "DISM component store cleanup completed".to_string();
                        }
                    }
                    Err(e) => {
                        status = "error".to_string();
                        detail = e;
                    }
                }
            }
        }
        other => {
            status = "warn".to_string();
            detail = format!("Unknown task id: {other}");
        }
    }

    CleanTaskResult {
        task_id: task_id.to_string(),
        status,
        detail,
        freed_bytes: freed,
        duration_ms: started.elapsed().as_millis() as u64,
        logs,
    }
}

pub fn run_deep_clean_tasks_with_progress<F>(
    task_ids: &[String],
    project_cache_paths: &[String],
    is_admin: bool,
    on_progress: F,
) -> DeepCleanRunReport
where
    F: Fn(DeepCleanProgressEvent) + Sync,
{
    let standard_ids: Vec<&String> = task_ids
        .iter()
        .filter(|id| id.as_str() != "dev_project_cache")
        .collect();
    let has_project_cache = !project_cache_paths.is_empty();
    let total_tasks = standard_ids.len() + usize::from(has_project_cache);

    let (parallel_ids, sequential_ids): (Vec<&String>, Vec<&String>) = standard_ids
        .into_iter()
        .partition(|id| {
            matches!(
                id.as_str(),
                "temp"
                    | "prefetch"
                    | "dumps"
                    | "logs"
                    | "browser"
                    | "store"
                    | "sysfiles"
                    | "dns"
                    | "recycle"
            )
        });

    let completed_count = AtomicUsize::new(0);
    let freed_acc = AtomicU64::new(0);
    let mut results = Vec::with_capacity(total_tasks);

    if !parallel_ids.is_empty() {
        let par_results: Vec<CleanTaskResult> = parallel_ids
            .par_iter()
            .map(|id| {
                let res = execute_single_task(id, is_admin);
                let done_idx = completed_count.fetch_add(1, Ordering::SeqCst) + 1;
                let total_now = freed_acc.fetch_add(res.freed_bytes, Ordering::SeqCst) + res.freed_bytes;
                on_progress(DeepCleanProgressEvent {
                    current_index: done_idx,
                    total_tasks,
                    current_task_id: (*id).clone(),
                    phase: "completed".to_string(),
                    completed_result: Some(res.clone()),
                    total_freed_bytes: total_now,
                });
                res
            })
            .collect();
        results.extend(par_results);
    }

    for id in sequential_ids {
        let next_idx = completed_count.load(Ordering::SeqCst) + 1;
        let current_freed = freed_acc.load(Ordering::SeqCst);
        on_progress(DeepCleanProgressEvent {
            current_index: next_idx,
            total_tasks,
            current_task_id: id.clone(),
            phase: "running".to_string(),
            completed_result: None,
            total_freed_bytes: current_freed,
        });
        let res = execute_single_task(id, is_admin);
        let done_idx = completed_count.fetch_add(1, Ordering::SeqCst) + 1;
        let total_now = freed_acc.fetch_add(res.freed_bytes, Ordering::SeqCst) + res.freed_bytes;
        on_progress(DeepCleanProgressEvent {
            current_index: done_idx,
            total_tasks,
            current_task_id: id.clone(),
            phase: "completed".to_string(),
            completed_result: Some(res.clone()),
            total_freed_bytes: total_now,
        });
        results.push(res);
    }

    let mut total_freed_bytes = freed_acc.load(Ordering::SeqCst);

    if has_project_cache {
        let current_index = total_tasks;
        on_progress(DeepCleanProgressEvent {
            current_index,
            total_tasks,
            current_task_id: "dev_project_cache".to_string(),
            phase: "running".to_string(),
            completed_result: None,
            total_freed_bytes,
        });
        let started = Instant::now();
        let outcomes: Vec<(bool, u64, String)> = project_cache_paths
            .par_iter()
            .map(|raw| {
                let p = Path::new(raw.trim());
                if !is_safe_project_cache_path(p) {
                    return (
                        false,
                        0,
                        format!("[WARN] Skipped unsafe or missing path: {raw}"),
                    );
                }
                let (sz, removed_files, skipped_files) = remove_tree_best_effort(p);
                let mb = sz as f64 / (1024.0 * 1024.0);
                if removed_files > 0 || !p.exists() {
                    (
                        true,
                        sz,
                        format!(
                            "[OK] {} -> {removed_files} files (~{mb:.2} MB), {skipped_files} skipped",
                            p.display()
                        ),
                    )
                } else {
                    (
                        false,
                        0,
                        format!("[SKIP] Locked/unremovable: {}", p.display()),
                    )
                }
            })
            .collect();

        let mut logs = Vec::with_capacity(outcomes.len());
        let mut freed = 0u64;
        let mut removed = 0usize;
        let mut skipped = 0usize;

        for (ok, sz, msg) in outcomes {
            if ok {
                removed += 1;
                freed = freed.saturating_add(sz);
            } else {
                skipped += 1;
            }
            logs.push(msg);
        }

        total_freed_bytes = total_freed_bytes.saturating_add(freed);
        let res = CleanTaskResult {
            task_id: "dev_project_cache".to_string(),
            status: if skipped > 0 && removed == 0 {
                "warn".to_string()
            } else {
                "ok".to_string()
            },
            detail: format!("{removed} project cache folders removed, {skipped} skipped"),
            freed_bytes: freed,
            duration_ms: started.elapsed().as_millis() as u64,
            logs,
        };
        on_progress(DeepCleanProgressEvent {
            current_index,
            total_tasks,
            current_task_id: "dev_project_cache".to_string(),
            phase: "completed".to_string(),
            completed_result: Some(res.clone()),
            total_freed_bytes,
        });
        results.push(res);
    }

    DeepCleanRunReport {
        total_freed_bytes,
        results,
    }
}

fn empty_recycle_bin_native() -> Result<bool, String> {
    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{E_UNEXPECTED, HWND};
        use windows::Win32::UI::Shell::{
            SHEmptyRecycleBinW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND,
        };

        let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
        let res = unsafe { SHEmptyRecycleBinW(HWND::default(), PCWSTR::null(), flags) };
        match res {
            Ok(()) => Ok(true),
            Err(e) if e.code() == E_UNEXPECTED => Ok(false),
            Err(e) => Err(format!("SHEmptyRecycleBinW failed: {e}")),
        }
    }
    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

fn filter_dism_output(raw: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for part in raw.split(['\r', '\n']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.contains('%') {
            continue;
        }
        if lines.last().is_some_and(|prev: &String| prev == trimmed) {
            continue;
        }
        lines.push(trimmed.to_string());
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_project_roots() {
        assert!(!is_safe_project_root(""));
        assert!(!is_safe_project_root(r"C:\"));
        assert!(!is_safe_project_root(r"C:\Windows"));
        assert!(!is_safe_project_root(r"C:\Windows\System32"));
    }

    #[test]
    fn validates_project_cache_paths_contextually() {
        let base = std::env::temp_dir().join(format!("bakwan_clean_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let nm = base.join("app").join("node_modules");
        let rust_target = base.join("rust_proj").join("target");
        let random_target = base.join("misc").join("target");
        fs::create_dir_all(&nm).unwrap();
        fs::create_dir_all(&rust_target).unwrap();
        fs::create_dir_all(&random_target).unwrap();
        fs::write(base.join("rust_proj").join("Cargo.toml"), "[package]").unwrap();

        assert!(is_safe_project_cache_path(&nm));
        assert!(is_safe_project_cache_path(&rust_target));
        assert!(!is_safe_project_cache_path(&random_target));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn clean_dir_contents_keeps_parent_folder() {
        let base = std::env::temp_dir().join(format!("bakwan_dir_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sub")).unwrap();
        fs::write(base.join("a.tmp"), b"hello").unwrap();
        fs::write(base.join("sub").join("b.tmp"), b"world").unwrap();

        let mut logs = Vec::new();
        let freed = clean_dir_contents(&base, &mut logs);
        assert!(freed >= 10);
        assert!(base.is_dir());
        assert_eq!(fs::read_dir(&base).unwrap().count(), 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn clean_dir_contents_clears_readonly_and_nested_files() {
        let base = std::env::temp_dir().join(format!("bakwan_ro_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("nested")).unwrap();
        let ro_file = base.join("nested").join("locked_ro.tmp");
        fs::write(&ro_file, b"readonly-bytes").unwrap();
        let mut perms = fs::metadata(&ro_file).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_file, perms).unwrap();

        let mut logs = Vec::new();
        let freed = clean_dir_contents(&base, &mut logs);
        assert_eq!(freed, 14);
        assert!(!ro_file.exists());
        assert_eq!(fs::read_dir(&base).unwrap().count(), 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn normal_dir_is_not_reparse_point() {
        let base = std::env::temp_dir().join(format!("bakwan_rp_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let meta = fs::symlink_metadata(&base).unwrap();
        assert!(!is_symlink_or_reparse_point(&meta));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dism_output_filter_removes_progress_bars() {
        let raw = "Deployment Image Servicing and Management tool\r\n[== 5.0% ]\r[== 5.0% ]\r[=== 65.0% ===]\r\nThe operation completed successfully.\r\nThe operation completed successfully.\r\n";
        let filtered = filter_dism_output(raw);
        assert_eq!(
            filtered,
            vec![
                "Deployment Image Servicing and Management tool",
                "The operation completed successfully."
            ]
        );
    }
}
