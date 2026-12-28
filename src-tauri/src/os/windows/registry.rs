use crate::collectors::winreg_util::{to_wide, RegKey};
use crate::models::permission::{AppType, RegistryHive};
use crate::os::{derive_display_name, parse_nonpackaged_path, OsError, RawConsentEntry};
use rayon::prelude::*;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND,
    WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::GetLogicalDrives;
use windows::Win32::System::Registry::{
    RegDeleteTreeW, RegEnumKeyExW, RegNotifyChangeKeyValue, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_NOTIFY, KEY_READ,
    KEY_SET_VALUE, KEY_WRITE, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, REG_SZ,
    REG_VALUE_TYPE,
};

const CONSENT_STORE_PATH: &str =
    r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

fn hive_root(hive: RegistryHive) -> HKEY {
    match hive {
        RegistryHive::Hkcu => HKEY_CURRENT_USER,
        RegistryHive::Hklm => HKEY_LOCAL_MACHINE,
    }
}

fn open_hive_key(hive: RegistryHive, subkey: &str, access: u32) -> Result<RegKey, OsError> {
    let wide = to_wide(subkey);
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegOpenKeyExW(
            hive_root(hive),
            PCWSTR(wide.as_ptr()),
            0,
            windows::Win32::System::Registry::REG_SAM_FLAGS(access),
            &mut hkey,
        )
    };
    if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
        return Err(OsError::KeyNotFound(subkey.to_string()));
    }
    if status == ERROR_ACCESS_DENIED {
        return Err(OsError::AccessDenied(
            "Administrator privileges required for HKLM changes. Use Run as Admin.".to_string(),
        ));
    }
    if status.is_err() {
        return Err(OsError::Registry(format!(
            "RegOpenKeyExW({subkey}) failed: {}",
            status.0
        )));
    }
    Ok(RegKey(hkey))
}

fn enum_subkeys(hkey: HKEY) -> Result<Vec<String>, OsError> {
    let mut names = Vec::new();
    let mut index = 0u32;
    loop {
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                hkey,
                index,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status.is_err() {
            return Err(OsError::Registry(format!(
                "RegEnumKeyExW failed at index {index}: {}",
                status.0
            )));
        }
        names.push(String::from_utf16_lossy(&buf[..len as usize]));
        index += 1;
    }
    Ok(names)
}

fn read_string_value(hkey: HKEY, value_name: &str) -> Option<String> {
    let wide_name = to_wide(value_name);
    let mut data_type = REG_VALUE_TYPE::default();
    let mut byte_len = 0u32;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut data_type),
            None,
            Some(&mut byte_len),
        )
    };
    if status.is_err() || byte_len == 0 || data_type != REG_SZ {
        return None;
    }
    let mut buf = vec![0u8; byte_len as usize];
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut data_type),
            Some(buf.as_mut_ptr()),
            Some(&mut byte_len),
        )
    };
    if status.is_err() {
        return None;
    }
    let u16_slice: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let trimmed = u16_slice
        .split(|&c| c == 0)
        .next()
        .unwrap_or(&u16_slice);
    Some(String::from_utf16_lossy(trimmed))
}

fn build_target_subkey(capability: &str, app_type: AppType, registry_key_name: &str) -> String {
    match app_type {
        AppType::Win32 => format!(r"{CONSENT_STORE_PATH}\{capability}\NonPackaged\{registry_key_name}"),
        AppType::Uwp | AppType::Unknown => {
            format!(r"{CONSENT_STORE_PATH}\{capability}\{registry_key_name}")
        }
    }
}

fn build_parent_subkey(capability: &str, app_type: AppType) -> String {
    match app_type {
        AppType::Win32 => format!(r"{CONSENT_STORE_PATH}\{capability}\NonPackaged"),
        AppType::Uwp | AppType::Unknown => format!(r"{CONSENT_STORE_PATH}\{capability}"),
    }
}

fn collect_hive_entries(hive: RegistryHive) -> Result<Vec<RawConsentEntry>, OsError> {
    let root = match open_hive_key(hive, CONSENT_STORE_PATH, KEY_READ.0) {
        Ok(k) => k,
        Err(OsError::KeyNotFound(_)) | Err(OsError::AccessDenied(_)) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };

    let capabilities = enum_subkeys(root.0)?;
    drop(root);

    let entries: Vec<RawConsentEntry> = capabilities
        .par_iter()
        .flat_map_iter(|cap| {
            let mut local = Vec::new();
            let cap_path = format!(r"{CONSENT_STORE_PATH}\{cap}");
            let Ok(cap_key) = open_hive_key(hive, &cap_path, KEY_READ.0) else {
                return local;
            };
            let Ok(subkeys) = enum_subkeys(cap_key.0) else {
                return local;
            };

            for sub in subkeys {
                if sub.eq_ignore_ascii_case("NonPackaged") {
                    let np_path = format!(r"{cap_path}\NonPackaged");
                    let Ok(np_key) = open_hive_key(hive, &np_path, KEY_READ.0) else {
                        continue;
                    };
                    let Ok(np_apps) = enum_subkeys(np_key.0) else {
                        continue;
                    };
                    for app_key_name in np_apps {
                        let full_sub = format!(r"{np_path}\{app_key_name}");
                        let Ok(app_key) = open_hive_key(hive, &full_sub, KEY_READ.0) else {
                            continue;
                        };
                        let val = read_string_value(app_key.0, "Value");
                        let app_id = parse_nonpackaged_path(&app_key_name);
                        let display_name = derive_display_name(&app_id, AppType::Win32);
                        local.push(RawConsentEntry {
                            app_identifier: app_id,
                            registry_key_name: app_key_name,
                            display_name,
                            app_type: AppType::Win32,
                            registry_hive: hive,
                            capability: cap.clone(),
                            value: val,
                        });
                    }
                } else {
                    let full_sub = format!(r"{cap_path}\{sub}");
                    let Ok(app_key) = open_hive_key(hive, &full_sub, KEY_READ.0) else {
                        continue;
                    };
                    let Some(val) = read_string_value(app_key.0, "Value") else {
                        // Capability-level metadata subkeys without "Value" are not app entries.
                        continue;
                    };
                    let display_name = derive_display_name(&sub, AppType::Uwp);
                    local.push(RawConsentEntry {
                        app_identifier: sub.clone(),
                        registry_key_name: sub,
                        display_name,
                        app_type: AppType::Uwp,
                        registry_hive: hive,
                        capability: cap.clone(),
                        value: Some(val),
                    });
                }
            }
            local
        })
        .collect();

    Ok(entries)
}

pub fn list_consent_entries() -> Result<Vec<RawConsentEntry>, OsError> {
    let (hkcu_res, hklm_res) = std::thread::scope(|s| {
        let hkcu = s.spawn(|| collect_hive_entries(RegistryHive::Hkcu));
        let hklm = s.spawn(|| collect_hive_entries(RegistryHive::Hklm));
        (
            hkcu.join().unwrap_or_else(|_| Ok(Vec::new())),
            hklm.join().unwrap_or_else(|_| Ok(Vec::new())),
        )
    });

    let mut entries = hkcu_res?;
    entries.extend(hklm_res?);
    entries.sort_by(|a, b| {
        let ha = match a.registry_hive {
            RegistryHive::Hkcu => 0u8,
            RegistryHive::Hklm => 1u8,
        };
        let hb = match b.registry_hive {
            RegistryHive::Hkcu => 0u8,
            RegistryHive::Hklm => 1u8,
        };
        ha.cmp(&hb)
            .then_with(|| a.capability.cmp(&b.capability))
            .then_with(|| a.app_identifier.cmp(&b.app_identifier))
            .then_with(|| a.registry_key_name.cmp(&b.registry_key_name))
    });
    Ok(entries)
}

pub fn revoke_permission(
    capability: &str,
    app_type: AppType,
    hive: RegistryHive,
    registry_key_name: &str,
) -> Result<(), OsError> {
    let subkey = build_target_subkey(capability, app_type, registry_key_name);
    let key = open_hive_key(hive, &subkey, KEY_SET_VALUE.0)?;
    let val_name = to_wide("Value");
    let deny_wide = to_wide("Deny");
    let byte_slice = unsafe {
        std::slice::from_raw_parts(deny_wide.as_ptr() as *const u8, deny_wide.len() * 2)
    };
    let status = unsafe {
        RegSetValueExW(
            key.0,
            PCWSTR(val_name.as_ptr()),
            0,
            REG_SZ,
            Some(byte_slice),
        )
    };
    if status == ERROR_ACCESS_DENIED {
        return Err(OsError::AccessDenied(
            "Administrator privileges required for HKLM changes. Use Run as Admin.".to_string(),
        ));
    }
    if status.is_err() {
        return Err(OsError::Registry(format!(
            "RegSetValueExW({subkey}) failed: {}",
            status.0
        )));
    }
    Ok(())
}

pub fn delete_permission_key(
    capability: &str,
    app_type: AppType,
    hive: RegistryHive,
    registry_key_name: &str,
) -> Result<(), OsError> {
    let parent_subkey = build_parent_subkey(capability, app_type);
    let parent = open_hive_key(hive, &parent_subkey, KEY_WRITE.0)?;
    let target_wide = to_wide(registry_key_name);
    let status = unsafe { RegDeleteTreeW(parent.0, PCWSTR(target_wide.as_ptr())) };
    if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
        return Err(OsError::KeyNotFound(format!(
            "{parent_subkey}\\{registry_key_name}"
        )));
    }
    if status == ERROR_ACCESS_DENIED {
        return Err(OsError::AccessDenied(
            "Administrator privileges required for HKLM changes. Use Run as Admin.".to_string(),
        ));
    }
    if status.is_err() {
        return Err(OsError::Registry(format!(
            "RegDeleteTreeW({registry_key_name}) failed: {}",
            status.0
        )));
    }
    Ok(())
}

pub fn is_drive_mounted(drive_letter: char) -> bool {
    let upper = drive_letter.to_ascii_uppercase();
    if !upper.is_ascii_uppercase() {
        return false;
    }
    let bit = 1u32 << ((upper as u8) - b'A');
    let mask = unsafe { GetLogicalDrives() };
    (mask & bit) != 0
}

pub fn wait_for_consent_store_change() -> Result<(), OsError> {
    let root = open_hive_key(RegistryHive::Hkcu, CONSENT_STORE_PATH, (KEY_NOTIFY | KEY_READ).0)?;
    let status: WIN32_ERROR = unsafe {
        RegNotifyChangeKeyValue(
            root.0,
            true,
            REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
            None,
            false,
        )
    };
    if status.is_err() {
        return Err(OsError::Registry(format!(
            "RegNotifyChangeKeyValue failed: {}",
            status.0
        )));
    }
    Ok(())
}
