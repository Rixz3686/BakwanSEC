pub mod ai_tools;
pub mod cleaner;
pub mod debloat;
pub mod device;
pub mod firewall;
pub mod inventory;
pub mod memory;
pub mod network;
pub mod network_tools;
pub mod optimize;
pub mod persistence;
pub mod policies;
pub mod posture;
pub mod processes;
pub mod repair;
pub mod services;
pub mod signature;
pub mod system_tweaks;

/// Spawns a subprocess without flashing a console window on Windows.
pub(crate) fn hidden_command(program: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

pub(crate) fn run_hidden_cmd(program: &str, args: &[&str]) -> Result<(i32, String), String> {
    let mut cmd = hidden_command(program);
    cmd.args(args);
    let out = cmd.output().map_err(|e| e.to_string())?;
    let code = out.status.code().unwrap_or(-1);
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((code, combined.trim().to_string()))
}

#[cfg(windows)]
pub(crate) mod winreg_util {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::ERROR_NO_MORE_ITEMS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
        RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, KEY_READ, KEY_WRITE, REG_BINARY,
        REG_DWORD, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
    };

    pub struct RegKey(pub HKEY);

    impl Drop for RegKey {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    pub fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn open_key(root: HKEY, subkey: &str) -> Option<RegKey> {
        let wide = to_wide(subkey);
        let mut hkey = HKEY::default();
        let status = unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR(wide.as_ptr()),
                0,
                REG_SAM_FLAGS(KEY_READ.0),
                &mut hkey,
            )
        };
        if status.is_ok() {
            Some(RegKey(hkey))
        } else {
            None
        }
    }

    pub fn read_dword(hkey: HKEY, name: &str) -> Option<u32> {
        let wide = to_wide(name);
        let mut dtype = REG_VALUE_TYPE::default();
        let mut val = 0u32;
        let mut len = 4u32;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wide.as_ptr()),
                None,
                Some(&mut dtype),
                Some(&mut val as *mut u32 as *mut u8),
                Some(&mut len),
            )
        };
        if status.is_ok() && dtype == REG_DWORD {
            Some(val)
        } else {
            None
        }
    }

    pub fn read_string(hkey: HKEY, name: &str) -> Option<String> {
        let wide = to_wide(name);
        let mut dtype = REG_VALUE_TYPE::default();
        let mut byte_len = 0u32;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wide.as_ptr()),
                None,
                Some(&mut dtype),
                None,
                Some(&mut byte_len),
            )
        };
        if status.is_err() || byte_len == 0 || (dtype != REG_SZ && dtype != REG_EXPAND_SZ) {
            return None;
        }
        let mut buf = vec![0u8; byte_len as usize];
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wide.as_ptr()),
                None,
                Some(&mut dtype),
                Some(buf.as_mut_ptr()),
                Some(&mut byte_len),
            )
        };
        if status.is_err() {
            return None;
        }
        let u16s: Vec<u16> = buf
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let trimmed = u16s.split(|&c| c == 0).next().unwrap_or(&u16s);
        Some(String::from_utf16_lossy(trimmed))
    }

    pub fn enum_subkeys(hkey: HKEY) -> Vec<String> {
        let mut out = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            let status = unsafe {
                RegEnumKeyExW(
                    hkey,
                    idx,
                    PWSTR(buf.as_mut_ptr()),
                    &mut len,
                    None,
                    PWSTR::null(),
                    None,
                    None,
                )
            };
            if status == ERROR_NO_MORE_ITEMS || status.is_err() {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
            idx += 1;
        }
        out
    }

    pub fn enum_string_values(hkey: HKEY) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut name_buf = [0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let mut dtype = 0u32;
            let mut data_buf = [0u8; 4096];
            let mut data_len = data_buf.len() as u32;
            let status = unsafe {
                RegEnumValueW(
                    hkey,
                    idx,
                    PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    Some(&mut dtype),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            if status == ERROR_NO_MORE_ITEMS || status.is_err() {
                break;
            }
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if dtype == REG_SZ.0 || dtype == REG_EXPAND_SZ.0 {
                let u16s: Vec<u16> = data_buf[..data_len as usize]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let trimmed = u16s.split(|&c| c == 0).next().unwrap_or(&u16s);
                out.push((name, String::from_utf16_lossy(trimmed)));
            }
            idx += 1;
        }
        out
    }

    pub fn write_dword(root: HKEY, subkey: &str, name: &str, value: u32) -> Result<(), String> {
        let subkey_w = to_wide(subkey);
        let name_w = to_wide(name);
        let mut hkey = HKEY::default();
        let create_res = unsafe {
            RegCreateKeyExW(
                root,
                PCWSTR(subkey_w.as_ptr()),
                0,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut hkey,
                None,
            )
        };
        if create_res.is_err() {
            return Err(format!("RegCreateKeyExW failed for {subkey}: {create_res:?}"));
        }
        let _guard = RegKey(hkey);
        let bytes = value.to_le_bytes();
        let set_res = unsafe {
            RegSetValueExW(
                hkey,
                PCWSTR(name_w.as_ptr()),
                0,
                REG_DWORD,
                Some(&bytes),
            )
        };
        if set_res.is_err() {
            return Err(format!("RegSetValueExW failed for {subkey}\\{name}: {set_res:?}"));
        }
        Ok(())
    }

    pub fn write_string(root: HKEY, subkey: &str, name: &str, value: &str) -> Result<(), String> {
        let subkey_w = to_wide(subkey);
        let name_w = to_wide(name);
        let val_w = to_wide(value);
        let mut hkey = HKEY::default();
        let create_res = unsafe {
            RegCreateKeyExW(
                root,
                PCWSTR(subkey_w.as_ptr()),
                0,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut hkey,
                None,
            )
        };
        if create_res.is_err() {
            return Err(format!("RegCreateKeyExW failed for {subkey}: {create_res:?}"));
        }
        let _guard = RegKey(hkey);
        let bytes = unsafe {
            std::slice::from_raw_parts(val_w.as_ptr() as *const u8, val_w.len() * 2)
        };
        let set_res = unsafe {
            RegSetValueExW(
                hkey,
                PCWSTR(name_w.as_ptr()),
                0,
                REG_SZ,
                Some(bytes),
            )
        };
        if set_res.is_err() {
            return Err(format!("RegSetValueExW failed for {subkey}\\{name}: {set_res:?}"));
        }
        Ok(())
    }

    pub fn delete_value(root: HKEY, subkey: &str, name: &str) -> Result<(), String> {
        let subkey_w = to_wide(subkey);
        let name_w = to_wide(name);
        let mut hkey = HKEY::default();
        let open_res = unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR(subkey_w.as_ptr()),
                0,
                KEY_WRITE,
                &mut hkey,
            )
        };
        if open_res.is_err() {
            return Ok(());
        }
        let _guard = RegKey(hkey);
        let del_res = unsafe { RegDeleteValueW(hkey, PCWSTR(name_w.as_ptr())) };
        if del_res.is_err() {
            // Value may already be absent; treat as benign during revert.
            return Ok(());
        }
        Ok(())
    }

    pub fn read_binary(hkey: HKEY, name: &str) -> Option<Vec<u8>> {
        let name_w = to_wide(name);
        let mut reg_type = REG_VALUE_TYPE::default();
        let mut size = 0u32;
        let res = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(name_w.as_ptr()),
                None,
                Some(&mut reg_type),
                None,
                Some(&mut size),
            )
        };
        if res.is_err() || reg_type != REG_BINARY || size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let res2 = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(name_w.as_ptr()),
                None,
                Some(&mut reg_type),
                Some(buf.as_mut_ptr()),
                Some(&mut size),
            )
        };
        if res2.is_err() {
            return None;
        }
        buf.truncate(size as usize);
        Some(buf)
    }

    pub fn write_binary(root: HKEY, subkey: &str, name: &str, data: &[u8]) -> Result<(), String> {
        let subkey_w = to_wide(subkey);
        let name_w = to_wide(name);
        let mut hkey = HKEY::default();
        let create_res = unsafe {
            RegCreateKeyExW(
                root,
                PCWSTR(subkey_w.as_ptr()),
                0,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut hkey,
                None,
            )
        };
        if create_res.is_err() {
            return Err(format!("RegCreateKeyExW failed for {subkey}: {create_res:?}"));
        }
        let _guard = RegKey(hkey);
        let set_res = unsafe {
            RegSetValueExW(
                hkey,
                PCWSTR(name_w.as_ptr()),
                0,
                REG_BINARY,
                Some(data),
            )
        };
        if set_res.is_err() {
            return Err(format!("RegSetValueExW failed for {subkey}\\{name}: {set_res:?}"));
        }
        Ok(())
    }
}
