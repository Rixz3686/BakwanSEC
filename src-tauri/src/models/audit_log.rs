use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    GrantDetected,
    AutoRevokedTtl,
    AutoRevokedExit,
    ManualRevoked,
    OrphanDetected,
    OrphanCleaned,
    TrustedUpdated,
    DeepCleanRun,
    DebloatApplied,
    DebloatReverted,
    MemoryCleaned,
}

impl AuditAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::GrantDetected => "grant_detected",
            Self::AutoRevokedTtl => "auto_revoked_ttl",
            Self::AutoRevokedExit => "auto_revoked_exit",
            Self::ManualRevoked => "manual_revoked",
            Self::OrphanDetected => "orphan_detected",
            Self::OrphanCleaned => "orphan_cleaned",
            Self::TrustedUpdated => "trusted_updated",
            Self::DeepCleanRun => "deep_clean_run",
            Self::DebloatApplied => "debloat_applied",
            Self::DebloatReverted => "debloat_reverted",
            Self::MemoryCleaned => "memory_cleaned",
        }
    }

    pub fn from_db(s: &str) -> Result<Self, String> {
        match s {
            "grant_detected" => Ok(Self::GrantDetected),
            "auto_revoked_ttl" => Ok(Self::AutoRevokedTtl),
            "auto_revoked_exit" => Ok(Self::AutoRevokedExit),
            "manual_revoked" => Ok(Self::ManualRevoked),
            "orphan_detected" => Ok(Self::OrphanDetected),
            "orphan_cleaned" => Ok(Self::OrphanCleaned),
            "trusted_updated" => Ok(Self::TrustedUpdated),
            "deep_clean_run" => Ok(Self::DeepCleanRun),
            "debloat_applied" => Ok(Self::DebloatApplied),
            "debloat_reverted" => Ok(Self::DebloatReverted),
            "memory_cleaned" => Ok(Self::MemoryCleaned),
            other => Err(format!("unknown audit action: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLog {
    pub id: i64,
    pub app_identifier: String,
    pub display_name: String,
    pub capability: String,
    pub action: AuditAction,
    pub details: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAuditLog {
    pub app_identifier: String,
    pub display_name: String,
    pub capability: String,
    pub action: AuditAction,
    pub details: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    pub default_ttl_minutes: u32,
    pub notify_on_new_grant: bool,
    pub ignore_unmounted_drives: bool,
    pub orphan_scan_interval_hours: u32,
}
