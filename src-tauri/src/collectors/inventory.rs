use crate::models::security::InstalledApp;
use rayon::prelude::*;
use std::collections::HashSet;

#[cfg(windows)]
use crate::collectors::winreg_util::{enum_subkeys, open_key, read_string};
#[cfg(windows)]
use windows::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

pub fn resolve_install_path(
    install_loc: Option<String>,
    display_icon: Option<String>,
    uninstall_str: Option<String>,
) -> String {
    if let Some(loc) = install_loc {
        let trimmed = loc.trim().trim_matches('"').trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(icon) = display_icon {
        let cleaned = icon.trim();
        let before_comma = match cleaned.rfind(',') {
            Some(idx) if cleaned[idx + 1..].trim().chars().all(|c| c.is_ascii_digit() || c == '-') => {
                cleaned[..idx].trim()
            }
            _ => cleaned,
        };
        let stripped = before_comma.trim_matches('"').trim();
        if !stripped.is_empty() {
            return stripped.to_string();
        }
    }
    if let Some(uninst) = uninstall_str {
        let trimmed = uninst.trim();
        if !trimmed.is_empty() && !trimmed.to_ascii_lowercase().contains("msiexec") {
            if let Some(rest) = trimmed.strip_prefix('"') {
                if let Some(end) = rest.find('"') {
                    let path = rest[..end].trim();
                    if !path.is_empty() {
                        return path.to_string();
                    }
                }
            }
            if let Some(exe_idx) = trimmed.to_ascii_lowercase().find(".exe") {
                let candidate = trimmed[..exe_idx + 4].trim();
                if !candidate.is_empty() {
                    return candidate.to_string();
                }
            }
        }
    }
    String::new()
}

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
            let uninstall_command = read_string(k.0, "UninstallString").unwrap_or_default();
            let install_location = resolve_install_path(
                read_string(k.0, "InstallLocation"),
                read_string(k.0, "DisplayIcon"),
                Some(uninstall_command.clone()),
            );
            Some(InstalledApp {
                name: display_name,
                version: read_string(k.0, "DisplayVersion").unwrap_or_default(),
                publisher: read_string(k.0, "Publisher").unwrap_or_default(),
                install_location,
                uninstall_command,
                source_scope: scope.to_string(),
            })
        })
        .collect()
}

#[cfg(windows)]
fn scan_msix_packages() -> Vec<InstalledApp> {
    const PACKAGES_KEY: &str =
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    let Some(base) = open_key(HKEY_CURRENT_USER, PACKAGES_KEY) else {
        return Vec::new();
    };
    let subkeys = enum_subkeys(base.0);
    subkeys
        .into_par_iter()
        .filter_map(|pkg_full_name| {
            let lower = pkg_full_name.to_ascii_lowercase();
            if lower.contains(".vclibs")
                || lower.contains(".net.native")
                || lower.contains(".ui.xaml")
                || lower.contains("windowsappruntime")
                || lower.contains(".directx")
            {
                return None;
            }
            let full = format!(r"{PACKAGES_KEY}\{pkg_full_name}");
            let k = open_key(HKEY_CURRENT_USER, &full)?;
            let root_folder = read_string(k.0, "PackageRootFolder").unwrap_or_default();
            if root_folder.trim().is_empty() {
                return None;
            }
            let raw_display = read_string(k.0, "DisplayName").unwrap_or_default();
            let pkg_short = pkg_full_name.split('_').next().unwrap_or(&pkg_full_name);
            let name = if !raw_display.is_empty()
                && !raw_display.starts_with("@{")
                && !raw_display.starts_with("ms-resource:")
            {
                raw_display
            } else {
                pkg_short.to_string()
            };
            let version = pkg_full_name
                .split('_')
                .nth(1)
                .unwrap_or_default()
                .to_string();
            let publisher = pkg_short
                .split('.')
                .next()
                .unwrap_or_default()
                .to_string();
            Some(InstalledApp {
                name,
                version,
                publisher,
                install_location: root_folder,
                uninstall_command: String::new(),
                source_scope: "MSIX / Store".to_string(),
            })
        })
        .collect()
}

pub fn collect_applications() -> Vec<InstalledApp> {
    #[cfg(windows)]
    let mut apps: Vec<InstalledApp> = {
        let mut list: Vec<InstalledApp> = [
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
            (
                HiveRoot::Hkcu,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                "HKCU 32-bit",
            ),
        ]
        .into_par_iter()
        .flat_map(|(root, subkey, scope)| scan_uninstall_hive(root, subkey, scope))
        .collect();
        list.extend(scan_msix_packages());
        list
    };

    #[cfg(not(windows))]
    let mut apps = Vec::new();

    apps.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.source_scope.cmp(&b.source_scope))
    });

    let mut seen = HashSet::new();
    apps.retain(|a| {
        seen.insert((
            a.name.to_ascii_lowercase(),
            a.version.to_ascii_lowercase(),
            a.install_location.to_ascii_lowercase(),
        ))
    });
    apps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_install_path_falls_back_to_icon_and_uninstall() {
        assert_eq!(
            resolve_install_path(Some(r#" "C:\Program Files\App" "#.into()), None, None),
            r"C:\Program Files\App"
        );
        assert_eq!(
            resolve_install_path(
                None,
                Some(r#""C:\Tools\app.exe",0"#.into()),
                Some(r"MsiExec.exe /I{123}".into()),
            ),
            r"C:\Tools\app.exe"
        );
        assert_eq!(
            resolve_install_path(
                Some(String::new()),
                None,
                Some(r#""C:\Users\Me\AppData\Local\Tool\unins000.exe" /SILENT"#.into()),
            ),
            r"C:\Users\Me\AppData\Local\Tool\unins000.exe"
        );
    }
}
