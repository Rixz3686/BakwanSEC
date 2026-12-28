use crate::models::security::SignatureCheckResult;
use std::path::Path;

#[cfg(windows)]
use windows::core::{GUID, PCWSTR};
#[cfg(windows)]
use windows::Win32::Foundation::{HWND, TRUST_E_NOSIGNATURE};
#[cfg(windows)]
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

pub fn verify_file_signature(path: &str) -> SignatureCheckResult {
    if path.trim().is_empty() || !Path::new(path).is_file() {
        return SignatureCheckResult {
            path: path.to_string(),
            status: "unknown".to_string(),
            details: "File does not exist on disk".to_string(),
        };
    }

    #[cfg(windows)]
    unsafe {
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide.as_ptr()),
            ..Default::default()
        };
        let mut action_id: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            ..Default::default()
        };

        let status = WinVerifyTrust(
            HWND::default(),
            &mut action_id,
            &mut data as *mut _ as *mut _,
        );

        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut action_id,
            &mut data as *mut _ as *mut _,
        );

        if status == 0 {
            SignatureCheckResult {
                path: path.to_string(),
                status: "signed".to_string(),
                details: "Valid Authenticode signature".to_string(),
            }
        } else if status == TRUST_E_NOSIGNATURE.0 {
            SignatureCheckResult {
                path: path.to_string(),
                status: "unsigned".to_string(),
                details: "No Authenticode signature present".to_string(),
            }
        } else {
            SignatureCheckResult {
                path: path.to_string(),
                status: "unknown".to_string(),
                details: format!("WinVerifyTrust returned 0x{status:08x}"),
            }
        }
    }

    #[cfg(not(windows))]
    SignatureCheckResult {
        path: path.to_string(),
        status: "unknown".to_string(),
        details: "Supported on Windows only".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_returns_unknown_signature() {
        let res = verify_file_signature(r"C:\NonExistent\missing_binary.exe");
        assert_eq!(res.status, "unknown");
    }
}
