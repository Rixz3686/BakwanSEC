#[cfg(windows)]
pub mod windows;

use crate::models::permission::{AppType, RegistryHive};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum OsError {
    #[error("registry error: {0}")]
    Registry(String),
    #[error("registry key not found: {0}")]
    KeyNotFound(String),
    #[error("access denied: {0}")]
    AccessDenied(String),
    #[error("appx error: {0}")]
    Appx(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawConsentEntry {
    pub app_identifier: String,
    pub registry_key_name: String,
    pub display_name: String,
    pub app_type: AppType,
    pub registry_hive: RegistryHive,
    pub capability: String,
    pub value: Option<String>,
}

pub trait PermissionProvider: Send + Sync {
    fn list_consent_entries(&self) -> Result<Vec<RawConsentEntry>, OsError>;
    fn revoke_permission(
        &self,
        capability: &str,
        app_type: AppType,
        hive: RegistryHive,
        registry_key_name: &str,
    ) -> Result<(), OsError>;
    fn delete_permission_key(
        &self,
        capability: &str,
        app_type: AppType,
        hive: RegistryHive,
        registry_key_name: &str,
    ) -> Result<(), OsError>;
    fn is_uwp_package_installed(&self, package_family_name: &str) -> Result<bool, OsError>;
    fn is_drive_mounted(&self, drive_letter: char) -> bool;
    fn file_exists(&self, path: &str) -> bool;
}

pub trait ProcessMonitor: Send + Sync {
    fn is_pid_running(&self, pid: u32) -> bool;
    fn is_process_name_running(&self, process_name: &str) -> bool;
    fn find_process_by_exe_path(&self, exe_path: &str) -> Option<(u32, String)>;
}

pub fn parse_nonpackaged_path(registry_key_name: &str) -> String {
    let mut path = registry_key_name.replace('#', "\\");
    let mut chars = path.chars();
    if let (Some(first), Some(':')) = (chars.next(), chars.next()) {
        if first.is_ascii_alphabetic() {
            let rest = &path[first.len_utf8()..];
            path = format!("{}{}", first.to_ascii_uppercase(), rest);
        }
    }
    path
}

pub fn extract_drive_letter(path: &str) -> Option<char> {
    let mut chars = path.chars();
    let drive = chars.next()?;
    let colon = chars.next()?;
    if drive.is_ascii_alphabetic() && colon == ':' {
        Some(drive.to_ascii_uppercase())
    } else {
        None
    }
}

fn humanize_tokens(raw: &str) -> String {
    let mut words = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = raw.chars().collect();

    for (i, &ch) in chars.iter().enumerate() {
        if ch == '_' || ch == '-' || ch == '.' || ch.is_whitespace() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            continue;
        }
        let prev_lower = i > 0 && chars[i - 1].is_ascii_lowercase();
        let next_lower = i + 1 < chars.len() && chars[i + 1].is_ascii_lowercase();
        let prev_upper = i > 0 && chars[i - 1].is_ascii_uppercase();
        if ch.is_ascii_uppercase() && !current.is_empty() && (prev_lower || (prev_upper && next_lower)) {
            words.push(std::mem::take(&mut current));
        }
        current.push(ch);
    }
    if !current.is_empty() {
        words.push(current);
    }

    words
        .into_iter()
        .map(|w| {
            let mut c = w.chars();
            match c.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), c.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn map_known_win32(stem: &str) -> Option<&'static str> {
    match stem.to_ascii_lowercase().as_str() {
        "msedge" => Some("Microsoft Edge"),
        "chrome" => Some("Google Chrome"),
        "firefox" => Some("Mozilla Firefox"),
        "brave" => Some("Brave Browser"),
        "opera" => Some("Opera Browser"),
        "code" => Some("Visual Studio Code"),
        "obs64" | "obs32" => Some("OBS Studio"),
        "ms-teams" | "teams" => Some("Microsoft Teams"),
        "windowsterminal" | "wt" => Some("Windows Terminal"),
        "pwsh" => Some("PowerShell 7"),
        "powershell" => Some("Windows PowerShell"),
        "vlc" => Some("VLC Media Player"),
        "discord" => Some("Discord"),
        "spotify" => Some("Spotify"),
        "slack" => Some("Slack"),
        "zoom" => Some("Zoom"),
        "telegram" => Some("Telegram"),
        "whatsapp" => Some("WhatsApp"),
        "steam" => Some("Steam"),
        _ => None,
    }
}

fn map_known_uwp(pkg: &str) -> Option<&'static str> {
    match pkg.to_ascii_lowercase().as_str() {
        "microsoft.windowscamera" => Some("Windows Camera"),
        "microsoft.screensketch" => Some("Snipping Tool"),
        "microsoft.windowssoundrecorder" => Some("Sound Recorder"),
        "microsoft.yourphone" => Some("Phone Link"),
        "microsoft.zunemusic" => Some("Media Player"),
        "microsoft.zunevideo" => Some("Movies & TV"),
        "microsoft.bingweather" => Some("Weather"),
        "microsoft.windowsmaps" => Some("Windows Maps"),
        "microsoft.windows.photos" => Some("Windows Photos"),
        "microsoft.microsoftedge.stable" => Some("Microsoft Edge"),
        "microsoft.gethelp" => Some("Get Help"),
        "microsoft.windowscalculator" => Some("Calculator"),
        "5319275a.whatsappdesktop" => Some("WhatsApp Desktop"),
        _ => None,
    }
}

pub fn derive_display_name(app_identifier: &str, app_type: AppType) -> String {
    match app_type {
        AppType::Win32 => {
            let file_name = app_identifier
                .rsplit(['\\', '/'])
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(app_identifier);
            let stem = file_name
                .strip_suffix(".exe")
                .or_else(|| file_name.strip_suffix(".EXE"))
                .unwrap_or(file_name);
            if let Some(known) = map_known_win32(stem) {
                return known.to_string();
            }
            let readable = humanize_tokens(stem);
            if readable.is_empty() {
                file_name.to_string()
            } else {
                readable
            }
        }
        AppType::Uwp => {
            let pkg_base = app_identifier
                .split('_')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(app_identifier);
            if let Some(known) = map_known_uwp(pkg_base) {
                return known.to_string();
            }
            let mut stripped = pkg_base;
            if let Some((prefix, rest)) = pkg_base.split_once('.') {
                let is_vendor = matches!(
                    prefix.to_ascii_lowercase().as_str(),
                    "microsoft"
                        | "microsoftwindows"
                        | "windows"
                        | "appleinc"
                        | "spotifyab"
                        | "adobesystemsincorporated"
                ) || prefix.chars().all(|c| c.is_ascii_hexdigit());
                if is_vendor && !rest.is_empty() {
                    stripped = rest;
                }
            }
            let readable = humanize_tokens(stripped);
            if readable.is_empty() {
                pkg_base.to_string()
            } else {
                readable
            }
        }
        AppType::Unknown => humanize_tokens(app_identifier),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win32_path_parser_preserves_registry_key_and_normalizes_disk_path() {
        let raw_key = "C:#Program Files#My App#app.exe";
        let parsed = parse_nonpackaged_path(raw_key);
        assert_eq!(parsed, r"C:\Program Files\My App\app.exe");
        assert_eq!(raw_key, "C:#Program Files#My App#app.exe");
        assert_eq!(extract_drive_letter(&parsed), Some('C'));
        assert_eq!(
            parse_nonpackaged_path("d:#Apps#tool.exe"),
            r"D:\Apps\tool.exe"
        );
    }

    #[test]
    fn derive_display_name_produces_readable_app_names() {
        assert_eq!(
            derive_display_name(r"C:\Program Files\Google\Chrome\Application\chrome.exe", AppType::Win32),
            "Google Chrome"
        );
        assert_eq!(
            derive_display_name(r"C:\Apps\my_cool_app.exe", AppType::Win32),
            "My Cool App"
        );
        assert_eq!(
            derive_display_name("Microsoft.WindowsCamera_8wekyb3d8bbwe", AppType::Uwp),
            "Windows Camera"
        );
        assert_eq!(
            derive_display_name("5319275A.WhatsAppDesktop_cv1g1gvanyjgm", AppType::Uwp),
            "WhatsApp Desktop"
        );
    }
}
