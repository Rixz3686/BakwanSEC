use serde::{Deserialize, Serialize};

#[cfg(windows)]
use crate::collectors::run_hidden_cmd;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsServiceInfo {
    pub name: String,
    pub display_name: String,
    pub status: String,
    pub startup_type: String,
    pub description: String,
}

const PROTECTED_SERVICES: &[&str] = &[
    "rpcss",
    "dcomlaunch",
    "lsm",
    "wininit",
    "csrss",
    "lsass",
    "samss",
    "power",
    "plugplay",
];

pub fn validate_service_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Invalid service name".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$'))
    {
        return Err("Service name contains disallowed characters".to_string());
    }
    Ok(trimmed.to_string())
}

pub fn is_protected_service(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    PROTECTED_SERVICES.contains(&lower.as_str())
}

pub fn map_startup_mode_arg(startup_type: &str) -> Result<&'static str, String> {
    match startup_type.trim().to_ascii_lowercase().as_str() {
        "automatic" | "auto" => Ok("auto"),
        "manual" | "demand" => Ok("demand"),
        "disabled" => Ok("disabled"),
        _ => Err(format!("Unsupported startup type: {startup_type}")),
    }
}

#[derive(Deserialize)]
struct RawCimService {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "DisplayName")]
    display_name: Option<String>,
    #[serde(rename = "State")]
    state: Option<String>,
    #[serde(rename = "StartMode")]
    start_mode: Option<String>,
    #[serde(rename = "Description")]
    description: Option<String>,
}

fn normalize_start_mode(raw: Option<String>) -> String {
    match raw.unwrap_or_default().as_str() {
        "Auto" => "Automatic".to_string(),
        "Manual" => "Manual".to_string(),
        "Disabled" => "Disabled".to_string(),
        other if !other.is_empty() => other.to_string(),
        _ => "Manual".to_string(),
    }
}

#[cfg(windows)]
pub fn list_windows_services() -> Result<Vec<WindowsServiceInfo>, String> {
    let ps = "Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,Description | ConvertTo-Json -Compress";
    let (code, out) = run_hidden_cmd(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", ps],
    )?;
    if code != 0 {
        return Err(format!("Failed to query services: {out}"));
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let raw_list: Vec<RawCimService> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| format!("Failed to parse services JSON: {e}"))?
    } else {
        vec![serde_json::from_str(trimmed)
            .map_err(|e| format!("Failed to parse service JSON: {e}"))?]
    };
    let mut list: Vec<WindowsServiceInfo> = raw_list
        .into_iter()
        .filter_map(|r| {
            let name = r.name?;
            let display_name = r.display_name.unwrap_or_else(|| name.clone());
            Some(WindowsServiceInfo {
                name,
                display_name,
                status: r.state.unwrap_or_else(|| "Unknown".to_string()),
                startup_type: normalize_start_mode(r.start_mode),
                description: r.description.unwrap_or_default(),
            })
        })
        .collect();
    list.sort_by_key(|a| a.display_name.to_ascii_lowercase());
    Ok(list)
}

#[cfg(not(windows))]
pub fn list_windows_services() -> Result<Vec<WindowsServiceInfo>, String> {
    Ok(Vec::new())
}

#[cfg(windows)]
pub fn control_windows_service(name: &str, action: &str) -> Result<String, String> {
    let svc = validate_service_name(name)?;
    match action {
        "start" => {
            let (code, out) = run_hidden_cmd("sc.exe", &["start", &svc])?;
            if code != 0 {
                return Err(format!("Failed to start '{svc}': {out}"));
            }
            Ok(format!("Started service '{svc}'"))
        }
        "stop" => {
            if is_protected_service(&svc) {
                return Err(format!("Cannot stop critical Windows service '{svc}'"));
            }
            let (code, out) = run_hidden_cmd("sc.exe", &["stop", &svc])?;
            if code != 0 {
                return Err(format!("Failed to stop '{svc}': {out}"));
            }
            Ok(format!("Stopped service '{svc}'"))
        }
        "restart" => {
            if is_protected_service(&svc) {
                return Err(format!("Cannot restart critical Windows service '{svc}'"));
            }
            let cmd = format!("Restart-Service -Name '{svc}' -Force -ErrorAction Stop");
            let (code, out) = run_hidden_cmd(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", &cmd],
            )?;
            if code != 0 {
                return Err(format!("Failed to restart '{svc}': {out}"));
            }
            Ok(format!("Restarted service '{svc}'"))
        }
        _ => Err(format!("Unsupported service action: {action}")),
    }
}

#[cfg(not(windows))]
pub fn control_windows_service(_name: &str, _action: &str) -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn set_service_startup_type(name: &str, startup_type: &str) -> Result<String, String> {
    let svc = validate_service_name(name)?;
    let mode = map_startup_mode_arg(startup_type)?;
    if mode == "disabled" && is_protected_service(&svc) {
        return Err(format!("Cannot disable critical Windows service '{svc}'"));
    }
    let (code, out) = run_hidden_cmd("sc.exe", &["config", &svc, "start=", mode])?;
    if code != 0 {
        return Err(format!("Failed to update startup type for '{svc}': {out}"));
    }
    Ok(format!("Set '{svc}' startup type to {startup_type}"))
}

#[cfg(not(windows))]
pub fn set_service_startup_type(_name: &str, _startup_type: &str) -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_validation_and_protection_work() {
        assert!(validate_service_name("DiagTrack").is_ok());
        assert!(validate_service_name("bad;name").is_err());
        assert!(is_protected_service("RpcSs"));
        assert!(!is_protected_service("DiagTrack"));
        assert_eq!(map_startup_mode_arg("Automatic").unwrap(), "auto");
        assert_eq!(map_startup_mode_arg("Manual").unwrap(), "demand");
        assert_eq!(map_startup_mode_arg("Disabled").unwrap(), "disabled");
        assert!(map_startup_mode_arg("Invalid").is_err());
    }
}
