use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevokeMode {
    Ttl,
    OnExit,
}

impl RevokeMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ttl => "ttl",
            Self::OnExit => "on_exit",
        }
    }

    pub fn from_db(s: &str) -> Result<Self, String> {
        match s {
            "ttl" => Ok(Self::Ttl),
            "on_exit" => Ok(Self::OnExit),
            other => Err(format!("unknown revoke_mode: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseStatus {
    Active,
    Revoked,
    Cancelled,
    Failed,
}

impl LeaseStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }

    pub fn from_db(s: &str) -> Result<Self, String> {
        match s {
            "active" => Ok(Self::Active),
            "revoked" => Ok(Self::Revoked),
            "cancelled" => Ok(Self::Cancelled),
            "failed" => Ok(Self::Failed),
            other => Err(format!("unknown lease status: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionLease {
    pub id: i64,
    pub app_permission_id: i64,
    pub revoke_mode: RevokeMode,
    pub expires_at: Option<String>,
    pub target_pid: Option<u32>,
    pub process_name: Option<String>,
    pub status: LeaseStatus,
    pub created_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewPermissionLease {
    pub app_permission_id: i64,
    pub revoke_mode: RevokeMode,
    pub expires_at: Option<String>,
    pub target_pid: Option<u32>,
    pub process_name: Option<String>,
    pub created_at: String,
}
