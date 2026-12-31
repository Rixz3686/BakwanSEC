use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[cfg(windows)]
use crate::collectors::winreg_util::{delete_value, enum_subkeys, open_key};
#[cfg(windows)]
use windows::core::PWSTR;
#[cfg(windows)]
use windows::Win32::System::Registry::{
    RegEnumValueW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEntry {
    pub id: String,
    pub hive: String,
    pub registry_path: String,
    pub value_name: String,
    pub value_data: String,
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRemoveResult {
    pub removed_count: usize,
    pub backup_file: Option<String>,
    pub errors: Vec<String>,
}

pub fn categorize_policy_path(path: &str) -> String {
    let lower = path.to_ascii_lowercase();
    if lower.contains("windowsupdate") {
        "Windows Update".to_string()
    } else if lower.contains("windows defender") || lower.contains("defender") {
        "Defender".to_string()
    } else if lower.contains("datacollection")
        || lower.contains("advertisinginfo")
        || lower.contains("windowsai")
        || lower.contains("windowscopilot")
        || lower.contains("cloudcontent")
        || lower.contains("appprivacy")
    {
        "Privacy & Telemetry".to_string()
    } else if lower.contains("\\edge") || lower.contains("\\chrome") {
        "Browser".to_string()
    } else if lower.contains("\\explorer") || lower.contains("\\windows search") {
        "Explorer & Shell".to_string()
    } else {
        "System".to_string()
    }
}

#[cfg(windows)]
fn enum_all_values(hkey: HKEY) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut name_buf = vec![0u16; 260];
        let mut name_len = name_buf.len() as u32;
        let mut reg_type = 0u32;
        let mut data_buf = vec![0u8; 2048];
        let mut data_len = data_buf.len() as u32;
        let res = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut reg_type),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        if res.is_err() {
            break;
        }
        let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let val_str = if reg_type == REG_DWORD.0 && data_len >= 4 {
            let v = u32::from_le_bytes([data_buf[0], data_buf[1], data_buf[2], data_buf[3]]);
            format!("{v} (0x{v:X})")
        } else if (reg_type == REG_SZ.0 || reg_type == REG_EXPAND_SZ.0) && data_len >= 2 {
            let u16s: Vec<u16> = data_buf[..data_len as usize]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let trimmed = u16s.split(|&c| c == 0).next().unwrap_or(&u16s);
            String::from_utf16_lossy(trimmed)
        } else {
            format!("<type:{reg_type}, {data_len} bytes>")
        };
        if !name.is_empty() {
            out.push((name, val_str));
        }
        idx += 1;
    }
    out
}

#[cfg(windows)]
fn walk_policy_tree(
    root: HKEY,
    hive_label: &str,
    subkey: &str,
    depth: usize,
    out: &mut Vec<PolicyEntry>,
) {
    if depth > 6 {
        return;
    }
    let Some(key) = open_key(root, subkey) else {
        return;
    };
    let category = categorize_policy_path(subkey);
    for (value_name, value_data) in enum_all_values(key.0) {
        out.push(PolicyEntry {
            id: format!("{hive_label}:{subkey}:{value_name}"),
            hive: hive_label.to_string(),
            registry_path: subkey.to_string(),
            value_name,
            value_data,
            category: category.clone(),
        });
    }
    for child in enum_subkeys(key.0) {
        let next = format!("{subkey}\\{child}");
        walk_policy_tree(root, hive_label, &next, depth + 1, out);
    }
}

#[cfg(windows)]
pub fn list_windows_policies() -> Result<Vec<PolicyEntry>, String> {
    let roots = [
        (HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Policies\Microsoft\Windows"),
        (HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Policies\Microsoft\Windows Defender"),
        (HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Policies\Microsoft\SQMClient"),
        (HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Policies\Microsoft\Edge"),
        (HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Policies\Google\Chrome"),
        (HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Policies\Mozilla\Firefox"),
        (HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies"),
        (HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Policies\Microsoft\Windows"),
        (HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Policies\Microsoft\Edge"),
        (HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies"),
    ];
    let mut out = Vec::new();
    for (root, hive, path) in roots {
        walk_policy_tree(root, hive, path, 0, &mut out);
    }
    out.sort_by(|a, b| a.category.cmp(&b.category).then(a.value_name.cmp(&b.value_name)));
    Ok(out)
}

#[cfg(not(windows))]
pub fn list_windows_policies() -> Result<Vec<PolicyEntry>, String> {
    Ok(Vec::new())
}

#[cfg(windows)]
pub fn remove_windows_policies(
    backup_dir: &Path,
    items: Vec<PolicyEntry>,
) -> Result<PolicyRemoveResult, String> {
    if items.is_empty() {
        return Ok(PolicyRemoveResult {
            removed_count: 0,
            backup_file: None,
            errors: Vec::new(),
        });
    }

    std::fs::create_dir_all(backup_dir)
        .map_err(|e| format!("Failed to create policy backup dir: {e}"))?;
    let ts = Utc::now().format("%Y%m%d_%H%M%S");
    let backup_path = backup_dir.join(format!("policies_backup_{ts}.json"));
    let json = serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?;
    std::fs::write(&backup_path, json).map_err(|e| format!("Failed to write backup: {e}"))?;

    let mut removed_count = 0usize;
    let mut errors = Vec::new();

    for item in items {
        let root = if item.hive.eq_ignore_ascii_case("HKCU") {
            HKEY_CURRENT_USER
        } else {
            HKEY_LOCAL_MACHINE
        };
        match delete_value(root, &item.registry_path, &item.value_name) {
            Ok(()) => removed_count += 1,
            Err(e) => errors.push(format!("{}\\{}: {e}", item.registry_path, item.value_name)),
        }
    }

    Ok(PolicyRemoveResult {
        removed_count,
        backup_file: Some(backup_path.to_string_lossy().into_owned()),
        errors,
    })
}

#[cfg(not(windows))]
pub fn remove_windows_policies(
    _backup_dir: &Path,
    _items: Vec<PolicyEntry>,
) -> Result<PolicyRemoveResult, String> {
    Err("Windows only".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn categorizes_policy_paths_accurately() {
        assert_eq!(
            categorize_policy_path(r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"),
            "Windows Update"
        );
        assert_eq!(
            categorize_policy_path(r"SOFTWARE\Policies\Microsoft\Windows\DataCollection"),
            "Privacy & Telemetry"
        );
        assert_eq!(
            categorize_policy_path(r"SOFTWARE\Policies\Microsoft\Edge"),
            "Browser"
        );
    }
}
