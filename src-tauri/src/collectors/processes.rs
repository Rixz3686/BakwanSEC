use crate::models::permission::AppType;
use crate::models::security::ProcessInfo;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[cfg(windows)]
fn collect_thread_counts() -> HashMap<u32, u32> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut map = HashMap::new();
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return map;
    };
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
        loop {
            map.insert(entry.th32ProcessID, entry.cntThreads);
            if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                break;
            }
        }
    }
    let _ = unsafe { CloseHandle(snap) };
    map
}

#[cfg(not(windows))]
fn collect_thread_counts() -> HashMap<u32, u32> {
    HashMap::new()
}

static PROCESS_LIST_STATE: OnceLock<Mutex<System>> = OnceLock::new();

fn redact_cmd(args: &[std::ffi::OsString]) -> String {
    let joined = args
        .iter()
        .map(|a| a.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    let lower = joined.to_ascii_lowercase();
    if lower.contains("token") || lower.contains("password") || lower.contains("secret") || lower.contains("api_key") {
        "[redacted sensitive arguments]".to_string()
    } else {
        joined
    }
}

pub fn collect_processes() -> Vec<ProcessInfo> {
    let lock = PROCESS_LIST_STATE.get_or_init(|| Mutex::new(System::new()));
    let Ok(mut sys) = lock.lock() else {
        return Vec::new();
    };
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_memory()
            .with_cpu(),
    );
    let thread_map = collect_thread_counts();
    let mut list: Vec<ProcessInfo> = sys
        .processes()
        .iter()
        .map(|(pid, proc_info)| {
            let pid_u32 = pid.as_u32();
            ProcessInfo {
                pid: pid_u32,
                parent_pid: proc_info.parent().map(|p| p.as_u32()),
                name: proc_info.name().to_string_lossy().into_owned(),
                exe_path: proc_info
                    .exe()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                cmd_line: redact_cmd(proc_info.cmd()),
                memory_mb: proc_info.memory() / (1024 * 1024),
                cpu_percent: proc_info.cpu_usage(),
                thread_count: thread_map.get(&pid_u32).copied().unwrap_or(0),
                start_time: proc_info.start_time(),
            }
        })
        .collect();
    list.sort_by_key(|a| std::cmp::Reverse(a.memory_mb));
    list
}

pub fn terminate_process(pid: u32) -> Result<String, String> {
    if pid == 0 || pid == 4 {
        return Err("Cannot terminate critical Windows system process".to_string());
    }
    if pid == std::process::id() {
        return Err("Cannot terminate BakwanSEC itself from the process list".to_string());
    }
    let lock = PROCESS_LIST_STATE.get_or_init(|| Mutex::new(System::new()));
    let mut sys = lock
        .lock()
        .map_err(|_| "Process state lock poisoned".to_string())?;
    let target = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[target]),
        true,
        ProcessRefreshKind::nothing(),
    );
    let proc_info = sys
        .process(target)
        .ok_or_else(|| format!("Process PID {pid} is no longer running"))?;
    let name = proc_info.name().to_string_lossy().into_owned();
    if proc_info.kill() {
        Ok(name)
    } else {
        Err(format!(
            "Failed to stop {name} (PID {pid}). Try Run as Admin for elevated processes."
        ))
    }
}

pub fn terminate_matching_processes(
    app_identifier: &str,
    display_name: &str,
    app_type: AppType,
) -> Vec<u32> {
    let lock = PROCESS_LIST_STATE.get_or_init(|| Mutex::new(System::new()));
    let Ok(mut sys) = lock.lock() else {
        return Vec::new();
    };
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
    );

    let self_pid = std::process::id();
    let id_lower = app_identifier.to_ascii_lowercase();
    let exe_file_lower = Path::new(app_identifier)
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    let pkg_prefix = id_lower.split('_').next().unwrap_or(&id_lower).to_string();
    let short_name = pkg_prefix
        .rsplit('.')
        .next()
        .unwrap_or(&pkg_prefix)
        .to_string();
    let display_lower = display_name.to_ascii_lowercase();

    let mut killed = Vec::new();
    for (pid, proc_info) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if pid_u32 == 0 || pid_u32 == 4 || pid_u32 == self_pid {
            continue;
        }
        let proc_name_lower = proc_info.name().to_string_lossy().to_ascii_lowercase();
        let proc_stem = proc_name_lower
            .strip_suffix(".exe")
            .unwrap_or(&proc_name_lower);
        let exe_lower = proc_info
            .exe()
            .map(|p| p.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        let matched = match app_type {
            AppType::Win32 => {
                (!id_lower.is_empty() && exe_lower == id_lower)
                    || (!exe_file_lower.is_empty()
                        && exe_file_lower.ends_with(".exe")
                        && proc_name_lower == exe_file_lower)
            }
            AppType::Uwp | AppType::Unknown => {
                (!pkg_prefix.is_empty() && exe_lower.contains(&pkg_prefix))
                    || (short_name.len() >= 4 && proc_stem == short_name)
                    || (display_lower.len() >= 4 && proc_stem == display_lower)
            }
        };

        if matched && proc_info.kill() {
            killed.push(pid_u32);
        }
    }
    killed
}

pub fn reset_process_cache() {
    if let Some(lock) = PROCESS_LIST_STATE.get() {
        if let Ok(mut sys) = lock.lock() {
            *sys = System::new();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_process_cache_clears_cached_processes() {
        let _ = collect_processes();
        reset_process_cache();
        if let Some(lock) = PROCESS_LIST_STATE.get() {
            let sys = lock.lock().expect("lock process state");
            assert!(sys.processes().is_empty());
        }
    }
}
