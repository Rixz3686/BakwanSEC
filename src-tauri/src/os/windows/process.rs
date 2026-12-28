use crate::os::ProcessMonitor;
use std::sync::Mutex;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

pub struct WindowsProcessMonitor {
    system: Mutex<System>,
}

impl WindowsProcessMonitor {
    pub fn new() -> Self {
        Self {
            system: Mutex::new(System::new()),
        }
    }
}

impl Default for WindowsProcessMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessMonitor for WindowsProcessMonitor {
    fn is_pid_running(&self, pid: u32) -> bool {
        let Ok(mut sys) = self.system.lock() else {
            return false;
        };
        let target = Pid::from_u32(pid);
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[target]),
            true,
            ProcessRefreshKind::nothing(),
        );
        sys.process(target).is_some()
    }

    fn is_process_name_running(&self, process_name: &str) -> bool {
        let Ok(mut sys) = self.system.lock() else {
            return false;
        };
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing(),
        );
        sys.processes().values().any(|p| {
            p.name()
                .to_string_lossy()
                .eq_ignore_ascii_case(process_name)
        })
    }

    fn find_process_by_exe_path(&self, exe_path: &str) -> Option<(u32, String)> {
        let mut sys = self.system.lock().ok()?;
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
        );
        for (pid, proc_info) in sys.processes() {
            if let Some(exe) = proc_info.exe() {
                if exe.to_string_lossy().eq_ignore_ascii_case(exe_path) {
                    return Some((
                        pid.as_u32(),
                        proc_info.name().to_string_lossy().into_owned(),
                    ));
                }
            }
        }
        None
    }
}
