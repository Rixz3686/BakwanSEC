use crate::models::security::InstalledApp;
use rayon::prelude::*;

#[cfg(windows)]
use crate::collectors::winreg_util::{enum_subkeys, open_key, read_string};
#[cfg(windows)]
use windows::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

#[cfg(windows)]
#[derive(Copy, Clone)]
enum HiveRoot {
    Hklm,
    Hkcu,
}

#[cfg(windows)]
impl HiveRoot {
    fn as_hkey(self) -> HKEY {
        match self {
            HiveRoot::Hklm => HKEY_LOCAL_MACHINE,
            HiveRoot::Hkcu => HKEY_CURRENT_USER,
        }
    }
}

#[cfg(windows)]
fn scan_uninstall_hive(root_kind: HiveRoot, subkey: &str, scope: &str) -> Vec<InstalledApp> {
    let root = root_kind.as_hkey();
    let Some(base) = open_key(root, subkey) else {
        return Vec::new();
    };
    let subkeys = enum_subkeys(base.0);
    subkeys
        .into_par_iter()
        .filter_map(|name| {
            let hkey = root_kind.as_hkey();
            let full = format!(r"{subkey}\{name}");
            let k = open_key(hkey, &full)?;
            let display_name = read_string(k.0, "DisplayName")?;
            if display_name.trim().is_empty() {
                return None;
            }
            Some(InstalledApp {
                name: display_name,
                version: read_string(k.0, "DisplayVersion").unwrap_or_default(),
                publisher: read_string(k.0, "Publisher").unwrap_or_default(),
                install_location: read_string(k.0, "InstallLocation").unwrap_or_default(),
                uninstall_command: read_string(k.0, "UninstallString").unwrap_or_default(),
                source_scope: scope.to_string(),
            })
        })
        .collect()
}

pub fn collect_applications() -> Vec<InstalledApp> {
    #[cfg(windows)]
    let mut apps: Vec<InstalledApp> = [
        (
            HiveRoot::Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "HKLM 64-bit",
        ),
        (
            HiveRoot::Hklm,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            "HKLM 32-bit",
        ),
        (
            HiveRoot::Hkcu,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "HKCU User",
        ),
    ]
    .into_par_iter()
    .flat_map(|(root, subkey, scope)| scan_uninstall_hive(root, subkey, scope))
    .collect();

    #[cfg(not(windows))]
    let mut apps = Vec::new();

    apps.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.source_scope.cmp(&b.source_scope))
    });
    apps
}
