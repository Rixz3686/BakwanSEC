use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU32, Ordering};

#[cfg(windows)]
use crate::collectors::{hidden_command, run_hidden_cmd};

static ACTIVE_REPAIR_PID: AtomicU32 = AtomicU32::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairStepResult {
    pub step_id: String,
    pub status: String,
    pub exit_code: i32,
    pub output: String,
    pub reboot_required: bool,
}

pub fn build_repair_command(
    step_id: &str,
    repair_mode: bool,
) -> Result<(&'static str, Vec<&'static str>), String> {
    match step_id {
        "dism" => Ok((
            "dism.exe",
            vec![
                "/Online",
                "/Cleanup-Image",
                if repair_mode {
                    "/RestoreHealth"
                } else {
                    "/ScanHealth"
                },
            ],
        )),
        "sfc" => Ok((
            "sfc.exe",
            vec![if repair_mode { "/scannow" } else { "/verifyonly" }],
        )),
        "chkdsk" => {
            if repair_mode {
                Ok(("cmd.exe", vec!["/C", "echo Y|chkdsk C: /f"]))
            } else {
                Ok(("chkdsk.exe", vec!["C:"]))
            }
        }
        _ => Err(format!("Unknown repair step: {step_id}")),
    }
}

#[cfg(windows)]
pub fn run_repair_step(step_id: &str, repair_mode: bool) -> Result<RepairStepResult, String> {
    let (program, args) = build_repair_command(step_id, repair_mode)?;
    let mut cmd = hidden_command(program);
    cmd.args(&args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = cmd.spawn().map_err(|e| e.to_string())?;
    ACTIVE_REPAIR_PID.store(child.id(), Ordering::SeqCst);
    let out = child.wait_with_output().map_err(|e| {
        ACTIVE_REPAIR_PID.store(0, Ordering::SeqCst);
        e.to_string()
    })?;
    ACTIVE_REPAIR_PID.store(0, Ordering::SeqCst);
    let exit_code = out.status.code().unwrap_or(-1);
    let output = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .trim()
    .to_string();
    let lower = output.to_ascii_lowercase();
    let reboot_required = step_id == "chkdsk"
        && repair_mode
        && (lower.contains("scheduled") || lower.contains("next time the system restarts"));

    let status = if exit_code == 0 || reboot_required {
        if lower.contains("found corrupt files") && !repair_mode {
            "warning".to_string()
        } else {
            "ok".to_string()
        }
    } else {
        "error".to_string()
    };

    Ok(RepairStepResult {
        step_id: step_id.to_string(),
        status,
        exit_code,
        output,
        reboot_required,
    })
}

#[cfg(windows)]
pub fn cancel_repair_operation() -> Result<String, String> {
    let pid = ACTIVE_REPAIR_PID.swap(0, Ordering::SeqCst);
    if pid == 0 {
        return Ok("No active repair process running.".to_string());
    }
    let pid_str = pid.to_string();
    let _ = run_hidden_cmd("taskkill.exe", &["/PID", &pid_str, "/T", "/F"]);
    Ok(format!("Stopped active repair process (PID {pid})."))
}

#[cfg(not(windows))]
pub fn cancel_repair_operation() -> Result<String, String> {
    Ok("No active repair process running.".to_string())
}

#[cfg(not(windows))]
pub fn run_repair_step(_step_id: &str, _repair_mode: bool) -> Result<RepairStepResult, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn launch_diagnostic_tool(tool_id: &str) -> Result<String, String> {
    match tool_id {
        "battery_report" => {
            let out_path = std::env::temp_dir().join("bakwansec-battery-report.html");
            let out_str = out_path.to_string_lossy().into_owned();
            let (code, out) =
                run_hidden_cmd("powercfg.exe", &["/batteryreport", "/output", &out_str])?;
            if code != 0 {
                return Err(format!("powercfg failed (exit {code}): {out}"));
            }
            std::process::Command::new("cmd.exe")
                .args(["/C", "start", "", &out_str])
                .spawn()
                .map_err(|e| format!("Failed to open battery report: {e}"))?;
            Ok(format!("Battery report opened: {out_str}"))
        }
        "memory_diag" => {
            std::process::Command::new("mdsched.exe")
                .spawn()
                .map_err(|e| format!("Failed to launch Windows Memory Diagnostic: {e}"))?;
            Ok("Launched Windows Memory Diagnostic.".to_string())
        }
        "disk_optimize" => {
            std::process::Command::new("dfrgui.exe")
                .spawn()
                .map_err(|e| format!("Failed to launch Optimize Drives: {e}"))?;
            Ok("Launched Optimize Drives.".to_string())
        }
        "event_viewer" => {
            std::process::Command::new("cmd.exe")
                .args(["/C", "start", "", "eventvwr.msc"])
                .spawn()
                .map_err(|e| format!("Failed to launch Event Viewer: {e}"))?;
            Ok("Launched Event Viewer.".to_string())
        }
        _ => Err(format!("Unknown diagnostic tool: {tool_id}")),
    }
}

#[cfg(not(windows))]
pub fn launch_diagnostic_tool(_tool_id: &str) -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_expected_repair_commands() {
        let (p, a) = build_repair_command("dism", false).unwrap();
        assert_eq!(p, "dism.exe");
        assert!(a.contains(&"/ScanHealth"));

        let (p2, a2) = build_repair_command("sfc", true).unwrap();
        assert_eq!(p2, "sfc.exe");
        assert_eq!(a2, vec!["/scannow"]);

        assert!(build_repair_command("unknown", false).is_err());
    }
}
