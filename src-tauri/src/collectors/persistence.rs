use crate::models::security::PersistenceItem;
use std::path::Path;

#[cfg(windows)]
use crate::collectors::run_hidden_cmd;
#[cfg(windows)]
use crate::collectors::winreg_util::{
    delete_value, enum_string_values, open_key, read_binary, write_binary, write_string,
};
#[cfg(windows)]
use windows::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

pub fn assess_persistence_risk(command: &str) -> (String, Option<String>) {
    let lower = command.to_ascii_lowercase();
    if lower.contains("-encodedcommand") || lower.contains(" -enc ") {
        return (
            "high".to_string(),
            Some("Uses encoded PowerShell command arguments".to_string()),
        );
    }
    if lower.contains("\\temp\\") || lower.contains("\\users\\public\\") {
        return (
            "medium".to_string(),
            Some("Launches from Temp or Public writable directory".to_string()),
        );
    }
    ("low".to_string(), None)
}

pub fn extract_target_path(command: &str) -> Option<String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            let p = rest[..end].trim();
            return if p.is_empty() { None } else { Some(p.to_string()) };
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    for ext in [".exe", ".bat", ".cmd", ".ps1", ".vbs", ".lnk"] {
        if let Some(idx) = lower.find(ext) {
            let end = idx + ext.len();
            let candidate = trimmed[..end].trim();
            if !candidate.is_empty() {
                return Some(candidate.to_string());
            }
        }
    }
    trimmed.split_whitespace().next().map(|s| s.to_string())
}

pub fn estimate_startup_impact(name: &str, command: &str, mechanism: &str) -> String {
    let combined = format!("{name} {command}").to_ascii_lowercase();
    let high_markers = [
        "discord", "steam", "spotify", "chrome", "msedge", "firefox", "teams", "slack",
        "docker", "onedrive", "epic", "riot", "adobe", "update", "electron", "java",
    ];
    if high_markers.iter().any(|m| combined.contains(m)) {
        return "high".to_string();
    }
    if mechanism == "Scheduled Task" || combined.contains("\\windows\\") {
        return "low".to_string();
    }
    "medium".to_string()
}

pub fn infer_publisher(command: &str, mechanism: &str) -> String {
    let lower = command.to_ascii_lowercase();
    if lower.contains("\\windows\\") || mechanism == "Scheduled Task" {
        return "Microsoft Windows".to_string();
    }
    if let Some(target) = extract_target_path(command) {
        let parts: Vec<&str> = target.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
        for (idx, part) in parts.iter().enumerate() {
            if (part.eq_ignore_ascii_case("Program Files")
                || part.eq_ignore_ascii_case("Program Files (x86)"))
                && idx + 1 < parts.len()
            {
                return parts[idx + 1].to_string();
            }
        }
    }
    "Local / Third-Party".to_string()
}

#[cfg(windows)]
fn is_startup_approved_enabled(root: HKEY, approved_subkey: &str, name: &str) -> bool {
    let Some(key) = open_key(root, approved_subkey) else {
        return true;
    };
    let Some(bytes) = read_binary(key.0, name) else {
        return true;
    };
    bytes.first().map(|b| (b & 0x01) == 0).unwrap_or(true)
}

#[cfg(windows)]
fn scan_run_key(
    root: HKEY,
    subkey: &str,
    approved_subkey: Option<&str>,
    mechanism: &str,
    scope: &str,
    location_label: &str,
    out: &mut Vec<PersistenceItem>,
) {
    let Some(key) = open_key(root, subkey) else {
        return;
    };
    for (name, command) in enum_string_values(key.0) {
        let (risk_level, risk_reason) = assess_persistence_risk(&command);
        let enabled = approved_subkey
            .map(|ak| is_startup_approved_enabled(root, ak, &name))
            .unwrap_or(true);
        let impact = estimate_startup_impact(&name, &command, mechanism);
        let publisher = infer_publisher(&command, mechanism);
        let target_path = extract_target_path(&command);
        out.push(PersistenceItem {
            id: format!("{scope}:{mechanism}:{name}"),
            mechanism: mechanism.to_string(),
            name,
            command,
            scope: scope.to_string(),
            enabled,
            impact,
            publisher,
            location_label: location_label.to_string(),
            target_path,
            risk_level,
            risk_reason,
        });
    }
}

#[cfg(windows)]
fn scan_startup_dir(
    dir: &Path,
    approved_root: HKEY,
    approved_subkey: &str,
    scope: &str,
    out: &mut Vec<PersistenceItem>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let cmd = path.to_string_lossy().into_owned();
        let (risk_level, risk_reason) = assess_persistence_risk(&cmd);
        let enabled = is_startup_approved_enabled(approved_root, approved_subkey, &file_name);
        let impact = estimate_startup_impact(&file_name, &cmd, "Startup Folder");
        let publisher = infer_publisher(&cmd, "Startup Folder");
        out.push(PersistenceItem {
            id: format!("{scope}:Startup Folder:{file_name}"),
            mechanism: "Startup Folder".to_string(),
            name: file_name,
            command: cmd.clone(),
            scope: scope.to_string(),
            enabled,
            impact,
            publisher,
            location_label: format!("{scope} Startup Folder"),
            target_path: Some(cmd),
            risk_level,
            risk_reason,
        });
    }
}

pub fn collect_persistence() -> Vec<PersistenceItem> {
    let mut items = Vec::new();

    #[cfg(windows)]
    {
        let (r1, r2, r3, r4, s1, s2, tasks) = std::thread::scope(|s| {
            let h1 = s.spawn(|| {
                let mut out = Vec::new();
                scan_run_key(
                    HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Run",
                    Some(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
                    "Registry Run",
                    "HKCU",
                    "HKCU Run",
                    &mut out,
                );
                out
            });
            let h2 = s.spawn(|| {
                let mut out = Vec::new();
                scan_run_key(
                    HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                    None,
                    "Registry RunOnce",
                    "HKCU",
                    "HKCU RunOnce",
                    &mut out,
                );
                out
            });
            let h3 = s.spawn(|| {
                let mut out = Vec::new();
                scan_run_key(
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    Some(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
                    "Registry Run",
                    "HKLM",
                    "HKLM Run",
                    &mut out,
                );
                out
            });
            let h4 = s.spawn(|| {
                let mut out = Vec::new();
                scan_run_key(
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                    Some(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"),
                    "Registry Run (32-bit)",
                    "HKLM",
                    "HKLM Run32",
                    &mut out,
                );
                out
            });
            let h5 = s.spawn(|| {
                let mut out = Vec::new();
                if let Ok(appdata) = std::env::var("APPDATA") {
                    let user_startup = Path::new(&appdata)
                        .join("Microsoft")
                        .join("Windows")
                        .join("Start Menu")
                        .join("Programs")
                        .join("Startup");
                    scan_startup_dir(
                        &user_startup,
                        HKEY_CURRENT_USER,
                        r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
                        "User",
                        &mut out,
                    );
                }
                out
            });
            let h6 = s.spawn(|| {
                let mut out = Vec::new();
                if let Ok(program_data) = std::env::var("ProgramData") {
                    let common_startup = Path::new(&program_data)
                        .join("Microsoft")
                        .join("Windows")
                        .join("Start Menu")
                        .join("Programs")
                        .join("Startup");
                    scan_startup_dir(
                        &common_startup,
                        HKEY_LOCAL_MACHINE,
                        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
                        "All Users",
                        &mut out,
                    );
                }
                out
            });
            let h7 = s.spawn(|| {
                fn walk_tasks(
                    root: &Path,
                    dir: &Path,
                    depth: usize,
                    out: &mut Vec<PersistenceItem>,
                ) {
                    if depth > 6 {
                        return;
                    }
                    let Ok(entries) = std::fs::read_dir(dir) else {
                        return;
                    };
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.is_dir() {
                            walk_tasks(root, &path, depth + 1, out);
                        } else if path.is_file() {
                            let rel = path
                                .strip_prefix(root)
                                .unwrap_or(&path)
                                .to_string_lossy()
                                .replace('/', "\\");
                            let tn = format!("\\{rel}");
                            let cmd = path.to_string_lossy().into_owned();
                            let enabled = std::fs::read_to_string(&path)
                                .map(|xml| !xml.to_ascii_lowercase().contains("<enabled>false</enabled>"))
                                .unwrap_or(true);
                            let impact = estimate_startup_impact(&tn, &cmd, "Scheduled Task");
                            out.push(PersistenceItem {
                                id: format!("System:Scheduled Task:{tn}"),
                                mechanism: "Scheduled Task".to_string(),
                                name: tn,
                                command: cmd.clone(),
                                scope: "System".to_string(),
                                enabled,
                                impact,
                                publisher: "Windows Scheduled Task".to_string(),
                                location_label: "Scheduled Task".to_string(),
                                target_path: Some(cmd),
                                risk_level: "low".to_string(),
                                risk_reason: None,
                            });
                        }
                    }
                }
                let mut out = Vec::new();
                let tasks_dir = Path::new(r"C:\Windows\System32\Tasks");
                walk_tasks(tasks_dir, tasks_dir, 0, &mut out);
                out
            });

            (
                h1.join().unwrap_or_default(),
                h2.join().unwrap_or_default(),
                h3.join().unwrap_or_default(),
                h4.join().unwrap_or_default(),
                h5.join().unwrap_or_default(),
                h6.join().unwrap_or_default(),
                h7.join().unwrap_or_default(),
            )
        });

        items.extend(r1);
        items.extend(r2);
        items.extend(r3);
        items.extend(r4);
        items.extend(s1);
        items.extend(s2);
        items.extend(tasks);
    }

    items
}

#[cfg(windows)]
fn resolve_registry_keys(item: &PersistenceItem) -> Option<(HKEY, &'static str, Option<&'static str>)> {
    match (item.scope.as_str(), item.mechanism.as_str()) {
        ("HKCU", "Registry Run") => Some((
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            Some(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
        )),
        ("HKCU", "Registry RunOnce") => Some((
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            None,
        )),
        ("HKLM", "Registry Run") => Some((
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            Some(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
        )),
        ("HKLM", "Registry Run (32-bit)") => Some((
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            Some(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"),
        )),
        ("User", "Startup Folder") => Some((
            HKEY_CURRENT_USER,
            "",
            Some(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"),
        )),
        ("All Users", "Startup Folder") => Some((
            HKEY_LOCAL_MACHINE,
            "",
            Some(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"),
        )),
        _ => None,
    }
}

#[cfg(windows)]
pub fn toggle_startup_item(item: &PersistenceItem, enable: bool) -> Result<String, String> {
    if item.name.trim().is_empty() {
        return Err("Invalid startup item name".to_string());
    }
    if item.mechanism == "Scheduled Task" {
        let flag = if enable { "/ENABLE" } else { "/DISABLE" };
        let (code, out) = run_hidden_cmd("schtasks.exe", &["/Change", "/TN", &item.name, flag])?;
        if code != 0 {
            return Err(format!("schtasks failed (exit {code}): {out}"));
        }
        return Ok(format!(
            "{} scheduled task '{}'",
            if enable { "Enabled" } else { "Disabled" },
            item.name
        ));
    }

    let Some((root, _, Some(approved_subkey))) = resolve_registry_keys(item) else {
        return Err(format!(
            "Toggle is not supported for {} ({})",
            item.mechanism, item.scope
        ));
    };

    let mut data = [0u8; 12];
    data[0] = if enable { 0x02 } else { 0x03 };
    write_binary(root, approved_subkey, &item.name, &data)?;
    Ok(format!(
        "{} '{}'",
        if enable { "Enabled" } else { "Disabled" },
        item.name
    ))
}

#[cfg(not(windows))]
pub fn toggle_startup_item(_item: &PersistenceItem, _enable: bool) -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn delete_startup_item(item: &PersistenceItem) -> Result<String, String> {
    if item.name.trim().is_empty() {
        return Err("Invalid startup item name".to_string());
    }
    if item.mechanism == "Scheduled Task" {
        let (code, out) = run_hidden_cmd("schtasks.exe", &["/Delete", "/TN", &item.name, "/F"])?;
        if code != 0 {
            return Err(format!("schtasks delete failed (exit {code}): {out}"));
        }
        return Ok(format!("Removed scheduled task '{}'", item.name));
    }
    if item.mechanism == "Startup Folder" {
        let p = Path::new(&item.command);
        if p.exists() {
            std::fs::remove_file(p).map_err(|e| format!("Failed to remove shortcut: {e}"))?;
        }
        if let Some((root, _, Some(approved))) = resolve_registry_keys(item) {
            let _ = delete_value(root, approved, &item.name);
        }
        return Ok(format!("Removed startup shortcut '{}'", item.name));
    }
    let Some((root, subkey, approved)) = resolve_registry_keys(item) else {
        return Err(format!("Unsupported startup scope '{}'", item.scope));
    };
    delete_value(root, subkey, &item.name)?;
    if let Some(app_key) = approved {
        let _ = delete_value(root, app_key, &item.name);
    }
    Ok(format!("Removed startup entry '{}'", item.name))
}

#[cfg(not(windows))]
pub fn delete_startup_item(_item: &PersistenceItem) -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn add_startup_item(name: &str, command: &str, scope: &str) -> Result<String, String> {
    let clean_name = name.trim();
    let clean_cmd = command.trim();
    if clean_name.is_empty() || clean_cmd.is_empty() {
        return Err("Name and command are required".to_string());
    }
    let (root, subkey) = if scope.eq_ignore_ascii_case("HKLM") {
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run")
    } else {
        (HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run")
    };
    write_string(root, subkey, clean_name, clean_cmd)?;
    Ok(format!("Added '{clean_name}' to {scope} Run"))
}

#[cfg(not(windows))]
pub fn add_startup_item(_name: &str, _command: &str, _scope: &str) -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn open_item_location(path: &str) -> Result<(), String> {
    let clean = extract_target_path(path).unwrap_or_else(|| path.trim().to_string());
    if clean.is_empty() {
        return Err("No path available".to_string());
    }
    let target = Path::new(&clean);
    let arg = if target.exists() {
        format!("/select,{}", target.display())
    } else if let Some(parent) = target.parent().filter(|p| p.exists()) {
        parent.display().to_string()
    } else {
        return Err(format!("Path not found: {clean}"));
    };
    std::process::Command::new("explorer.exe")
        .arg(arg)
        .spawn()
        .map_err(|e| format!("Failed to open Explorer: {e}"))?;
    Ok(())
}

#[cfg(not(windows))]
pub fn open_item_location(_path: &str) -> Result<(), String> {
    Err("Windows only".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistence_risk_flags_encoded_powershell_and_temp_paths() {
        let (lvl, _) = assess_persistence_risk("powershell.exe -EncodedCommand SQBFAFgA");
        assert_eq!(lvl, "high");

        let (lvl_temp, _) = assess_persistence_risk(r"C:\Users\Alice\AppData\Local\Temp\up.exe");
        assert_eq!(lvl_temp, "medium");

        let (lvl_ok, reason) = assess_persistence_risk(r"C:\Program Files\App\app.exe");
        assert_eq!(lvl_ok, "low");
        assert!(reason.is_none());
    }

    #[test]
    fn extract_target_path_handles_quoted_and_args() {
        assert_eq!(
            extract_target_path(r#""C:\Program Files\App\app.exe" --minimized"#),
            Some(r"C:\Program Files\App\app.exe".to_string())
        );
        assert_eq!(
            extract_target_path(r"C:\Windows\System32\cmd.exe /c echo hi"),
            Some(r"C:\Windows\System32\cmd.exe".to_string())
        );
    }
}
