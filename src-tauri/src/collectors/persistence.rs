use crate::models::security::PersistenceItem;
use std::path::Path;

#[cfg(windows)]
use crate::collectors::winreg_util::{enum_string_values, open_key};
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

#[cfg(windows)]
fn scan_run_key(root: HKEY, subkey: &str, mechanism: &str, scope: &str, out: &mut Vec<PersistenceItem>) {
    let Some(key) = open_key(root, subkey) else {
        return;
    };
    for (name, command) in enum_string_values(key.0) {
        let (risk_level, risk_reason) = assess_persistence_risk(&command);
        out.push(PersistenceItem {
            mechanism: mechanism.to_string(),
            name,
            command,
            scope: scope.to_string(),
            risk_level,
            risk_reason,
        });
    }
}

fn scan_startup_dir(dir: &Path, scope: &str, out: &mut Vec<PersistenceItem>) {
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
        out.push(PersistenceItem {
            mechanism: "Startup Folder".to_string(),
            name: file_name,
            command: cmd,
            scope: scope.to_string(),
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
                    "Registry Run",
                    "HKCU",
                    &mut out,
                );
                out
            });
            let h2 = s.spawn(|| {
                let mut out = Vec::new();
                scan_run_key(
                    HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                    "Registry RunOnce",
                    "HKCU",
                    &mut out,
                );
                out
            });
            let h3 = s.spawn(|| {
                let mut out = Vec::new();
                scan_run_key(
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    "Registry Run",
                    "HKLM",
                    &mut out,
                );
                out
            });
            let h4 = s.spawn(|| {
                let mut out = Vec::new();
                scan_run_key(
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                    "Registry Run (32-bit)",
                    "HKLM",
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
                    scan_startup_dir(&user_startup, "User", &mut out);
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
                    scan_startup_dir(&common_startup, "All Users", &mut out);
                }
                out
            });
            let h7 = s.spawn(|| {
                let mut out = Vec::new();
                let tasks_dir = Path::new(r"C:\Windows\System32\Tasks");
                if let Ok(entries) = std::fs::read_dir(tasks_dir) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.is_file() {
                            let name = entry.file_name().to_string_lossy().into_owned();
                            out.push(PersistenceItem {
                                mechanism: "Scheduled Task".to_string(),
                                name,
                                command: path.to_string_lossy().into_owned(),
                                scope: "System".to_string(),
                                risk_level: "low".to_string(),
                                risk_reason: None,
                            });
                        }
                    }
                }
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
}
