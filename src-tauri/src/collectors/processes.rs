use crate::models::security::ProcessInfo;
use std::sync::{Mutex, OnceLock};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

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
    let mut list: Vec<ProcessInfo> = sys
        .processes()
        .iter()
        .map(|(pid, proc_info)| ProcessInfo {
            pid: pid.as_u32(),
            parent_pid: proc_info.parent().map(|p| p.as_u32()),
            name: proc_info.name().to_string_lossy().into_owned(),
            exe_path: proc_info
                .exe()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            cmd_line: redact_cmd(proc_info.cmd()),
            memory_mb: proc_info.memory() / (1024 * 1024),
            cpu_percent: proc_info.cpu_usage(),
            start_time: proc_info.start_time(),
        })
        .collect();
    list.sort_by_key(|a| std::cmp::Reverse(a.memory_mb));
    list
}
