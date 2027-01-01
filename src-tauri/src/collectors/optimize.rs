use serde::{Deserialize, Serialize};

#[cfg(windows)]
use crate::collectors::run_hidden_cmd;
#[cfg(windows)]
use crate::collectors::winreg_util::{delete_value, open_key, read_dword, write_dword};
#[cfg(windows)]
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PowerPlanInfo {
    pub guid: String,
    pub name: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptimizeControlsSnapshot {
    pub power_plans: Vec<PowerPlanInfo>,
    pub windows_update_mode: String,
}

pub fn validate_guid(guid: &str) -> Result<String, String> {
    let trimmed = guid.trim();
    if trimmed.len() != 36 {
        return Err("Invalid power plan GUID length.".to_string());
    }
    for (idx, ch) in trimmed.chars().enumerate() {
        let is_dash_pos = matches!(idx, 8 | 13 | 18 | 23);
        if is_dash_pos {
            if ch != '-' {
                return Err("Invalid GUID format.".to_string());
            }
        } else if !ch.is_ascii_hexdigit() {
            return Err("Invalid GUID characters.".to_string());
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub fn validate_plan_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("Plan name must be 1 to 64 characters.".to_string());
    }
    if trimmed.chars().any(|c| "&|;<>^\"'\r\n\0".contains(c)) {
        return Err("Plan name contains invalid characters.".to_string());
    }
    Ok(trimmed.to_string())
}

pub fn parse_powercfg_list(output: &str) -> Vec<PowerPlanInfo> {
    let mut plans = Vec::new();
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("power scheme guid:") {
            continue;
        }
        let Some(after_colon) = line.split(':').nth(1) else {
            continue;
        };
        let rest = after_colon.trim();
        let guid = rest.split_whitespace().next().unwrap_or("");
        if validate_guid(guid).is_err() {
            continue;
        }
        let name = if let (Some(open), Some(close)) = (rest.find('('), rest.rfind(')')) {
            if close > open {
                rest[open + 1..close].trim().to_string()
            } else {
                guid.to_string()
            }
        } else {
            guid.to_string()
        };
        let active = rest.trim_end().ends_with('*');
        plans.push(PowerPlanInfo {
            guid: guid.to_ascii_lowercase(),
            name,
            active,
        });
    }
    plans
}

#[cfg(windows)]
fn detect_windows_update_mode() -> String {
    let wu = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
    let au = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
    let no_auto = open_key(HKEY_LOCAL_MACHINE, au)
        .and_then(|k| read_dword(k.0, "NoAutoUpdate"))
        .unwrap_or(0);
    if no_auto == 1 {
        return "Disabled".to_string();
    }
    let au_opt = open_key(HKEY_LOCAL_MACHINE, au)
        .and_then(|k| read_dword(k.0, "AUOptions"))
        .unwrap_or(0);
    if au_opt == 2 {
        return "Manually".to_string();
    }
    let defer = open_key(HKEY_LOCAL_MACHINE, wu)
        .and_then(|k| read_dword(k.0, "DeferFeatureUpdatesPeriodInDays"))
        .unwrap_or(0);
    if defer >= 365 {
        return "Security".to_string();
    }
    "Default".to_string()
}

#[cfg(windows)]
pub fn get_optimize_controls() -> OptimizeControlsSnapshot {
    let power_plans = run_hidden_cmd("powercfg.exe", &["/list"])
        .map(|(_, out)| parse_powercfg_list(&out))
        .unwrap_or_default();

    let windows_update_mode = detect_windows_update_mode();

    OptimizeControlsSnapshot {
        power_plans,
        windows_update_mode,
    }
}

#[cfg(not(windows))]
pub fn get_optimize_controls() -> OptimizeControlsSnapshot {
    OptimizeControlsSnapshot {
        power_plans: Vec::new(),
        windows_update_mode: "Default".to_string(),
    }
}

#[cfg(windows)]
pub fn set_active_power_plan(guid: &str) -> Result<String, String> {
    let g = validate_guid(guid)?;
    let (code, out) = run_hidden_cmd("powercfg.exe", &["/setactive", &g])?;
    if code != 0 {
        return Err(format!("powercfg /setactive failed: {out}"));
    }
    Ok(format!("Active power plan set to {g}"))
}

#[cfg(not(windows))]
pub fn set_active_power_plan(_guid: &str) -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn add_ultimate_power_plan() -> Result<String, String> {
    let (code, out) = run_hidden_cmd(
        "powercfg.exe",
        &["-duplicatescheme", "e9a42b02-d5df-448d-aa00-03f14749eb61"],
    )?;
    if code != 0 {
        return Err(format!("Failed to add Ultimate Performance plan: {out}"));
    }
    Ok("Ultimate Performance power plan added.".to_string())
}

#[cfg(not(windows))]
pub fn add_ultimate_power_plan() -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn create_custom_power_plan(base_guid: &str, name: &str) -> Result<String, String> {
    let base = validate_guid(base_guid)?;
    let clean_name = validate_plan_name(name)?;
    let (code, out) = run_hidden_cmd("powercfg.exe", &["/duplicatescheme", &base])?;
    if code != 0 {
        return Err(format!("powercfg /duplicatescheme failed: {out}"));
    }
    let new_guid = out
        .split_whitespace()
        .find_map(|tok| validate_guid(tok.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != '-')).ok())
        .ok_or_else(|| format!("Could not parse duplicated plan GUID from: {out}"))?;
    let (code2, out2) = run_hidden_cmd("powercfg.exe", &["/changename", &new_guid, &clean_name])?;
    if code2 != 0 {
        return Err(format!("powercfg /changename failed: {out2}"));
    }
    Ok(format!("Created power plan '{clean_name}' ({new_guid})."))
}

#[cfg(not(windows))]
pub fn create_custom_power_plan(_base_guid: &str, _name: &str) -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn set_windows_update_mode(mode: &str) -> Result<String, String> {
    let wu = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
    let au = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
    match mode {
        "Default" => {
            for val in [
                "DoNotConnectToWindowsUpdateInternetLocations",
                "DisableWindowsUpdateAccess",
                "DeferFeatureUpdates",
                "DeferFeatureUpdatesPeriodInDays",
                "DeferQualityUpdates",
                "DeferQualityUpdatesPeriodInDays",
            ] {
                let _ = delete_value(HKEY_LOCAL_MACHINE, wu, val);
            }
            for val in ["AUOptions", "NoAutoUpdate", "NoAutoRebootWithLoggedOnUsers"] {
                let _ = delete_value(HKEY_LOCAL_MACHINE, au, val);
            }
            for (svc, start) in [("wuauserv", 3u32), ("UsoSvc", 3), ("BITS", 2), ("DoSvc", 2)] {
                let path = format!(r"SYSTEM\CurrentControlSet\Services\{svc}");
                let _ = write_dword(HKEY_LOCAL_MACHINE, &path, "Start", start);
            }
            Ok("Windows Updates set to Default.".to_string())
        }
        "Security" => {
            write_dword(HKEY_LOCAL_MACHINE, au, "AUOptions", 3)?;
            write_dword(HKEY_LOCAL_MACHINE, au, "NoAutoUpdate", 0)?;
            write_dword(HKEY_LOCAL_MACHINE, au, "NoAutoRebootWithLoggedOnUsers", 1)?;
            write_dword(HKEY_LOCAL_MACHINE, wu, "DeferFeatureUpdates", 1)?;
            write_dword(HKEY_LOCAL_MACHINE, wu, "DeferFeatureUpdatesPeriodInDays", 365)?;
            write_dword(HKEY_LOCAL_MACHINE, wu, "DeferQualityUpdates", 1)?;
            write_dword(HKEY_LOCAL_MACHINE, wu, "DeferQualityUpdatesPeriodInDays", 0)?;
            let _ = delete_value(HKEY_LOCAL_MACHINE, wu, "DoNotConnectToWindowsUpdateInternetLocations");
            for svc in ["wuauserv", "UsoSvc", "BITS", "DoSvc"] {
                let path = format!(r"SYSTEM\CurrentControlSet\Services\{svc}");
                let _ = write_dword(HKEY_LOCAL_MACHINE, &path, "Start", 3);
            }
            Ok("Windows Updates set to Security Only (feature updates deferred 365 days).".to_string())
        }
        "Manually" => {
            write_dword(HKEY_LOCAL_MACHINE, au, "AUOptions", 2)?;
            write_dword(HKEY_LOCAL_MACHINE, au, "NoAutoUpdate", 0)?;
            write_dword(HKEY_LOCAL_MACHINE, au, "NoAutoRebootWithLoggedOnUsers", 1)?;
            for val in [
                "DeferFeatureUpdates",
                "DeferFeatureUpdatesPeriodInDays",
                "DeferQualityUpdates",
                "DeferQualityUpdatesPeriodInDays",
                "DoNotConnectToWindowsUpdateInternetLocations",
            ] {
                let _ = delete_value(HKEY_LOCAL_MACHINE, wu, val);
            }
            for svc in ["wuauserv", "UsoSvc", "BITS", "DoSvc"] {
                let path = format!(r"SYSTEM\CurrentControlSet\Services\{svc}");
                let _ = write_dword(HKEY_LOCAL_MACHINE, &path, "Start", 3);
            }
            Ok("Windows Updates set to Manual notification mode.".to_string())
        }
        "Disabled" => {
            write_dword(HKEY_LOCAL_MACHINE, au, "NoAutoUpdate", 1)?;
            write_dword(HKEY_LOCAL_MACHINE, au, "AUOptions", 1)?;
            write_dword(HKEY_LOCAL_MACHINE, au, "NoAutoRebootWithLoggedOnUsers", 1)?;
            write_dword(HKEY_LOCAL_MACHINE, wu, "DoNotConnectToWindowsUpdateInternetLocations", 1)?;
            write_dword(HKEY_LOCAL_MACHINE, wu, "DisableWindowsUpdateAccess", 1)?;
            for svc in ["wuauserv", "UsoSvc", "BITS"] {
                let path = format!(r"SYSTEM\CurrentControlSet\Services\{svc}");
                let _ = write_dword(HKEY_LOCAL_MACHINE, &path, "Start", 4);
                let _ = run_hidden_cmd("sc.exe", &["stop", svc]);
            }
            Ok("Windows Updates disabled via policy and service startup.".to_string())
        }
        _ => Err(format!("Unsupported Windows Update mode: {mode}")),
    }
}

#[cfg(not(windows))]
pub fn set_windows_update_mode(_mode: &str) -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_powercfg_list_output() {
        let sample = "\
Existing Power Schemes (* Active)
-----------------------------------
Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced) *
Power Scheme GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (High performance)
";
        let plans = parse_powercfg_list(sample);
        assert_eq!(plans.len(), 2);
        assert_eq!(plans[0].name, "Balanced");
        assert!(plans[0].active);
        assert_eq!(plans[1].name, "High performance");
        assert!(!plans[1].active);
    }

    #[test]
    fn validates_guids_and_plan_names() {
        assert!(validate_guid("381b4222-f694-41f0-9685-ff5bb260df2e").is_ok());
        assert!(validate_guid("bad-guid").is_err());
        assert!(validate_plan_name("Gaming Plan").is_ok());
        assert!(validate_plan_name("bad & cmd").is_err());
    }
}
