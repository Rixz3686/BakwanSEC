use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppType {
    Win32,
    Uwp,
    Unknown,
}

impl AppType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Win32 => "win32",
            Self::Uwp => "uwp",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_db(s: &str) -> Result<Self, String> {
        match s {
            "win32" => Ok(Self::Win32),
            "uwp" => Ok(Self::Uwp),
            "unknown" => Ok(Self::Unknown),
            other => Err(format!("unknown app_type: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryHive {
    Hkcu,
    Hklm,
}

impl RegistryHive {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Hkcu => "hkcu",
            Self::Hklm => "hklm",
        }
    }

    pub fn from_db(s: &str) -> Result<Self, String> {
        match s {
            "hkcu" => Ok(Self::Hkcu),
            "hklm" => Ok(Self::Hklm),
            other => Err(format!("unknown registry_hive: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionStatus {
    Allow,
    Deny,
    Orphaned,
}

impl PermissionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Orphaned => "orphaned",
        }
    }

    pub fn from_db(s: &str) -> Result<Self, String> {
        match s {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            "orphaned" => Ok(Self::Orphaned),
            other => Err(format!("unknown current_status: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPermission {
    pub id: i64,
    pub app_identifier: String,
    pub registry_key_name: String,
    pub display_name: String,
    pub app_type: AppType,
    pub registry_hive: RegistryHive,
    pub capability: String,
    pub current_status: PermissionStatus,
    pub is_trusted: bool,
    pub last_checked_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAppPermission {
    pub app_identifier: String,
    pub registry_key_name: String,
    pub display_name: String,
    pub app_type: AppType,
    pub registry_hive: RegistryHive,
    pub capability: String,
    pub current_status: PermissionStatus,
    pub is_trusted: bool,
    pub last_checked_at: String,
}
