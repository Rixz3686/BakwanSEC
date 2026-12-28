use crate::db::{Database, DbError};
use crate::models::audit_log::{AppSettings, AuditAction, AuditLog, NewAuditLog};
use crate::models::lease::{LeaseStatus, NewPermissionLease, PermissionLease, RevokeMode};
use crate::models::permission::{
    AppPermission, AppType, NewAppPermission, PermissionStatus, RegistryHive,
};
use crate::models::security::{
    BaselineStatus, CheckStatus, CollectorHealth, FileBaseline, Incident, IncidentConfidence,
    IncidentSeverity, IncidentStatus, ManagedFirewallRule, NewFileBaseline, NewIncident,
    SecurityCheck,
};
use chrono::Utc;
use rusqlite::{params, OptionalExtension, Row};

fn row_to_permission(row: &Row<'_>) -> rusqlite::Result<AppPermission> {
    let app_type_str: String = row.get(4)?;
    let hive_str: String = row.get(5)?;
    let status_str: String = row.get(7)?;
    let is_trusted_int: i64 = row.get(8)?;
    Ok(AppPermission {
        id: row.get(0)?,
        app_identifier: row.get(1)?,
        registry_key_name: row.get(2)?,
        display_name: row.get(3)?,
        app_type: AppType::from_db(&app_type_str)
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, e.into()))?,
        registry_hive: RegistryHive::from_db(&hive_str)
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, e.into()))?,
        capability: row.get(6)?,
        current_status: PermissionStatus::from_db(&status_str)
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, e.into()))?,
        is_trusted: is_trusted_int != 0,
        last_checked_at: row.get(9)?,
    })
}

fn row_to_lease(row: &Row<'_>) -> rusqlite::Result<PermissionLease> {
    let mode_str: String = row.get(2)?;
    let pid_opt: Option<i64> = row.get(4)?;
    let status_str: String = row.get(6)?;
    Ok(PermissionLease {
        id: row.get(0)?,
        app_permission_id: row.get(1)?,
        revoke_mode: RevokeMode::from_db(&mode_str)
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, e.into()))?,
        expires_at: row.get(3)?,
        target_pid: pid_opt.map(|p| p as u32),
        process_name: row.get(5)?,
        status: LeaseStatus::from_db(&status_str)
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, e.into()))?,
        created_at: row.get(7)?,
        revoked_at: row.get(8)?,
    })
}

fn row_to_audit_log(row: &Row<'_>) -> rusqlite::Result<AuditLog> {
    let action_str: String = row.get(4)?;
    Ok(AuditLog {
        id: row.get(0)?,
        app_identifier: row.get(1)?,
        display_name: row.get(2)?,
        capability: row.get(3)?,
        action: AuditAction::from_db(&action_str)
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, e.into()))?,
        details: row.get(5)?,
        created_at: row.get(6)?,
    })
}

impl Database {
    pub fn upsert_permission(&self, perm: &NewAppPermission) -> Result<i64, DbError> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO app_permissions (
                    app_identifier, registry_key_name, display_name, app_type,
                    registry_hive, capability, current_status, is_trusted, last_checked_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                ON CONFLICT(app_identifier, capability, registry_hive) DO UPDATE SET
                    registry_key_name = excluded.registry_key_name,
                    display_name = excluded.display_name,
                    app_type = excluded.app_type,
                    current_status = excluded.current_status,
                    last_checked_at = excluded.last_checked_at",
                params![
                    perm.app_identifier,
                    perm.registry_key_name,
                    perm.display_name,
                    perm.app_type.as_str(),
                    perm.registry_hive.as_str(),
                    perm.capability,
                    perm.current_status.as_str(),
                    i64::from(perm.is_trusted),
                    perm.last_checked_at,
                ],
            )?;
            let id: i64 = conn.query_row(
                "SELECT id FROM app_permissions WHERE app_identifier = ?1 AND capability = ?2 AND registry_hive = ?3",
                params![perm.app_identifier, perm.capability, perm.registry_hive.as_str()],
                |row| row.get(0),
            )?;
            Ok(id)
        })
    }

    pub fn sync_audit_batch(
        &self,
        items: &[(NewAppPermission, Option<NewAuditLog>)],
    ) -> Result<(), DbError> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            {
                let mut upsert_stmt = tx.prepare_cached(
                    "INSERT INTO app_permissions (
                        app_identifier, registry_key_name, display_name, app_type,
                        registry_hive, capability, current_status, is_trusted, last_checked_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                    ON CONFLICT(app_identifier, capability, registry_hive) DO UPDATE SET
                        registry_key_name = excluded.registry_key_name,
                        display_name = excluded.display_name,
                        app_type = excluded.app_type,
                        current_status = excluded.current_status,
                        last_checked_at = excluded.last_checked_at",
                )?;
                let mut log_stmt = tx.prepare_cached(
                    "INSERT INTO audit_logs (
                        app_identifier, display_name, capability, action, details, created_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?;

                for (perm, audit_opt) in items {
                    upsert_stmt.execute(params![
                        perm.app_identifier,
                        perm.registry_key_name,
                        perm.display_name,
                        perm.app_type.as_str(),
                        perm.registry_hive.as_str(),
                        perm.capability,
                        perm.current_status.as_str(),
                        i64::from(perm.is_trusted),
                        perm.last_checked_at,
                    ])?;
                    if let Some(log) = audit_opt {
                        log_stmt.execute(params![
                            log.app_identifier,
                            log.display_name,
                            log.capability,
                            log.action.as_str(),
                            log.details,
                            log.created_at,
                        ])?;
                    }
                }
            }
            tx.commit()?;
            Ok(())
        })
    }

    pub fn list_permissions(&self) -> Result<Vec<AppPermission>, DbError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, app_identifier, registry_key_name, display_name, app_type,
                        registry_hive, capability, current_status, is_trusted, last_checked_at
                 FROM app_permissions
                 ORDER BY display_name ASC, capability ASC",
            )?;
            let rows = stmt.query_map([], row_to_permission)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
        })
    }


    pub fn get_permission_by_id(&self, id: i64) -> Result<Option<AppPermission>, DbError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT id, app_identifier, registry_key_name, display_name, app_type,
                        registry_hive, capability, current_status, is_trusted, last_checked_at
                 FROM app_permissions WHERE id = ?1",
                params![id],
                row_to_permission,
            )
            .optional()
            .map_err(DbError::from)
        })
    }

    pub fn delete_permission(&self, id: i64) -> Result<usize, DbError> {
        self.with_conn(|conn| {
            Ok(conn.execute("DELETE FROM app_permissions WHERE id = ?1", params![id])?)
        })
    }

    pub fn set_permission_trusted(&self, id: i64, trusted: bool) -> Result<usize, DbError> {
        self.with_conn(|conn| {
            Ok(conn.execute(
                "UPDATE app_permissions SET is_trusted = ?1 WHERE id = ?2",
                params![i64::from(trusted), id],
            )?)
        })
    }

    pub fn update_permission_status(
        &self,
        id: i64,
        status: PermissionStatus,
        checked_at: &str,
    ) -> Result<usize, DbError> {
        self.with_conn(|conn| {
            Ok(conn.execute(
                "UPDATE app_permissions SET current_status = ?1, last_checked_at = ?2 WHERE id = ?3",
                params![status.as_str(), checked_at, id],
            )?)
        })
    }

    pub fn create_lease(&self, lease: &NewPermissionLease) -> Result<i64, DbError> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO permission_leases (
                    app_permission_id, revoke_mode, expires_at, target_pid,
                    process_name, status, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6)",
                params![
                    lease.app_permission_id,
                    lease.revoke_mode.as_str(),
                    lease.expires_at,
                    lease.target_pid.map(i64::from),
                    lease.process_name,
                    lease.created_at,
                ],
            )?;
            Ok(conn.last_insert_rowid())
        })
    }

    pub fn list_active_leases(&self) -> Result<Vec<PermissionLease>, DbError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, app_permission_id, revoke_mode, expires_at, target_pid,
                        process_name, status, created_at, revoked_at
                 FROM permission_leases
                 WHERE status = 'active'
                 ORDER BY created_at ASC",
            )?;
            let rows = stmt.query_map([], row_to_lease)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
        })
    }


    pub fn update_lease_status(
        &self,
        id: i64,
        status: LeaseStatus,
        revoked_at: Option<&str>,
    ) -> Result<usize, DbError> {
        self.with_conn(|conn| {
            Ok(conn.execute(
                "UPDATE permission_leases SET status = ?1, revoked_at = ?2 WHERE id = ?3",
                params![status.as_str(), revoked_at, id],
            )?)
        })
    }

    pub fn insert_audit_log(&self, log: &NewAuditLog) -> Result<i64, DbError> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO audit_logs (
                    app_identifier, display_name, capability, action, details, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    log.app_identifier,
                    log.display_name,
                    log.capability,
                    log.action.as_str(),
                    log.details,
                    log.created_at,
                ],
            )?;
            Ok(conn.last_insert_rowid())
        })
    }

    pub fn list_audit_logs(&self, limit: usize) -> Result<Vec<AuditLog>, DbError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, app_identifier, display_name, capability, action, details, created_at
                 FROM audit_logs
                 ORDER BY created_at DESC, id DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit as i64], row_to_audit_log)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
        })
    }


    pub fn get_setting(&self, key: &str) -> Result<Option<String>, DbError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT value FROM app_settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(DbError::from)
        })
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), DbError> {
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO app_settings (key, value, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at",
                params![key, value, now],
            )?;
            Ok(())
        })
    }

    pub fn get_all_settings(&self) -> Result<AppSettings, DbError> {
        let ttl_str = self.get_setting("default_ttl_minutes")?;
        let notify_str = self.get_setting("notify_on_new_grant")?;
        let ignore_str = self.get_setting("ignore_unmounted_drives")?;
        let interval_str = self.get_setting("orphan_scan_interval_hours")?;

        let default_ttl_minutes = ttl_str
            .as_deref()
            .unwrap_or("30")
            .parse::<u32>()
            .map_err(|e| DbError::InvalidData(format!("default_ttl_minutes: {e}")))?;
        let notify_on_new_grant = notify_str
            .as_deref()
            .unwrap_or("true")
            .parse::<bool>()
            .map_err(|e| DbError::InvalidData(format!("notify_on_new_grant: {e}")))?;
        let ignore_unmounted_drives = ignore_str
            .as_deref()
            .unwrap_or("true")
            .parse::<bool>()
            .map_err(|e| DbError::InvalidData(format!("ignore_unmounted_drives: {e}")))?;
        let orphan_scan_interval_hours = interval_str
            .as_deref()
            .unwrap_or("24")
            .parse::<u32>()
            .map_err(|e| DbError::InvalidData(format!("orphan_scan_interval_hours: {e}")))?;

        Ok(AppSettings {
            default_ttl_minutes,
            notify_on_new_grant,
            ignore_unmounted_drives,
            orphan_scan_interval_hours,
        })
    }

    pub fn upsert_security_check(&self, check: &SecurityCheck) -> Result<(), DbError> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO security_checks (
                    check_id, title, category, status, observed_value, expected_value,
                    explanation, risk, recommendation, checked_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                ON CONFLICT(check_id) DO UPDATE SET
                    title = excluded.title,
                    category = excluded.category,
                    status = excluded.status,
                    observed_value = excluded.observed_value,
                    expected_value = excluded.expected_value,
                    explanation = excluded.explanation,
                    risk = excluded.risk,
                    recommendation = excluded.recommendation,
                    checked_at = excluded.checked_at",
                params![
                    check.check_id,
                    check.title,
                    check.category,
                    check.status.as_str(),
                    check.observed_value,
                    check.expected_value,
                    check.explanation,
                    check.risk,
                    check.recommendation,
                    check.checked_at,
                ],
            )?;
            Ok(())
        })
    }

    pub fn list_security_checks(&self) -> Result<Vec<SecurityCheck>, DbError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT check_id, title, category, status, observed_value, expected_value,
                        explanation, risk, recommendation, checked_at
                 FROM security_checks
                 ORDER BY category ASC, title ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                let status_str: String = row.get(3)?;
                Ok(SecurityCheck {
                    check_id: row.get(0)?,
                    title: row.get(1)?,
                    category: row.get(2)?,
                    status: CheckStatus::from_db(&status_str).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            3,
                            rusqlite::types::Type::Text,
                            e.into(),
                        )
                    })?,
                    observed_value: row.get(4)?,
                    expected_value: row.get(5)?,
                    explanation: row.get(6)?,
                    risk: row.get(7)?,
                    recommendation: row.get(8)?,
                    checked_at: row.get(9)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
        })
    }


    pub fn upsert_file_baseline(&self, entry: &NewFileBaseline<'_>) -> Result<i64, DbError> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO file_baselines (
                    path, sha256, size_bytes, modified_at, status, last_hash, last_checked_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                ON CONFLICT(path) DO UPDATE SET
                    sha256 = excluded.sha256,
                    size_bytes = excluded.size_bytes,
                    modified_at = excluded.modified_at,
                    status = excluded.status,
                    last_hash = excluded.last_hash,
                    last_checked_at = excluded.last_checked_at",
                params![
                    entry.path,
                    entry.sha256,
                    entry.size_bytes as i64,
                    entry.modified_at,
                    entry.status.as_str(),
                    entry.last_hash,
                    entry.checked_at,
                ],
            )?;
            let id: i64 = conn.query_row(
                "SELECT id FROM file_baselines WHERE path = ?1",
                params![entry.path],
                |r| r.get(0),
            )?;
            Ok(id)
        })
    }

    pub fn update_file_baseline_status(
        &self,
        id: i64,
        status: BaselineStatus,
        last_hash: &str,
        checked_at: &str,
    ) -> Result<(), DbError> {
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE file_baselines SET status = ?1, last_hash = ?2, last_checked_at = ?3 WHERE id = ?4",
                params![status.as_str(), last_hash, checked_at, id],
            )?;
            Ok(())
        })
    }

    pub fn list_file_baselines(&self) -> Result<Vec<FileBaseline>, DbError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, path, sha256, size_bytes, modified_at, status, last_hash, last_checked_at
                 FROM file_baselines
                 ORDER BY path ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                let status_str: String = row.get(5)?;
                let size: i64 = row.get(3)?;
                Ok(FileBaseline {
                    id: row.get(0)?,
                    path: row.get(1)?,
                    sha256: row.get(2)?,
                    size_bytes: size.max(0) as u64,
                    modified_at: row.get(4)?,
                    status: BaselineStatus::from_db(&status_str).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            5,
                            rusqlite::types::Type::Text,
                            e.into(),
                        )
                    })?,
                    last_hash: row.get(6)?,
                    last_checked_at: row.get(7)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
        })
    }


    pub fn delete_file_baseline(&self, id: i64) -> Result<(), DbError> {
        self.with_conn(|conn| {
            conn.execute("DELETE FROM file_baselines WHERE id = ?1", params![id])?;
            Ok(())
        })
    }

    pub fn upsert_open_incident(&self, inc: &NewIncident) -> Result<i64, DbError> {
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            let existing: Option<i64> = conn
                .query_row(
                    "SELECT id FROM incidents WHERE rule_id = ?1 AND status != 'resolved' LIMIT 1",
                    params![inc.rule_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(id) = existing {
                conn.execute(
                    "UPDATE incidents
                     SET title = ?1, severity = ?2, confidence = ?3, summary = ?4,
                         evidence = ?5, recommendation = ?6, updated_at = ?7
                     WHERE id = ?8",
                    params![
                        inc.title,
                        inc.severity.as_str(),
                        inc.confidence.as_str(),
                        inc.summary,
                        inc.evidence,
                        inc.recommendation,
                        now,
                        id,
                    ],
                )?;
                Ok(id)
            } else {
                conn.execute(
                    "INSERT INTO incidents (
                        rule_id, title, severity, confidence, status, summary,
                        evidence, recommendation, created_at, updated_at
                    ) VALUES (?1, ?2, ?3, ?4, 'open', ?5, ?6, ?7, ?8, ?8)",
                    params![
                        inc.rule_id,
                        inc.title,
                        inc.severity.as_str(),
                        inc.confidence.as_str(),
                        inc.summary,
                        inc.evidence,
                        inc.recommendation,
                        now,
                    ],
                )?;
                Ok(conn.last_insert_rowid())
            }
        })
    }

    pub fn list_incidents(&self) -> Result<Vec<Incident>, DbError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, rule_id, title, severity, confidence, status, summary,
                        evidence, recommendation, created_at, updated_at
                 FROM incidents
                 ORDER BY updated_at DESC, id DESC",
            )?;
            let rows = stmt.query_map([], |row| {
                let sev: String = row.get(3)?;
                let conf: String = row.get(4)?;
                let st: String = row.get(5)?;
                Ok(Incident {
                    id: row.get(0)?,
                    rule_id: row.get(1)?,
                    title: row.get(2)?,
                    severity: IncidentSeverity::from_db(&sev).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            3,
                            rusqlite::types::Type::Text,
                            e.into(),
                        )
                    })?,
                    confidence: IncidentConfidence::from_db(&conf).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            4,
                            rusqlite::types::Type::Text,
                            e.into(),
                        )
                    })?,
                    status: IncidentStatus::from_db(&st).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            5,
                            rusqlite::types::Type::Text,
                            e.into(),
                        )
                    })?,
                    summary: row.get(6)?,
                    evidence: row.get(7)?,
                    recommendation: row.get(8)?,
                    created_at: row.get(9)?,
                    updated_at: row.get(10)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
        })
    }


    pub fn update_incident_status(&self, id: i64, status: IncidentStatus) -> Result<(), DbError> {
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE incidents SET status = ?1, updated_at = ?2 WHERE id = ?3",
                params![status.as_str(), now, id],
            )?;
            Ok(())
        })
    }

    pub fn upsert_collector_status(
        &self,
        name: &str,
        status: &str,
        message: Option<&str>,
    ) -> Result<(), DbError> {
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO collector_status (name, status, last_run_at, message)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(name) DO UPDATE SET
                    status = excluded.status,
                    last_run_at = excluded.last_run_at,
                    message = excluded.message",
                params![name, status, now, message],
            )?;
            Ok(())
        })
    }

    pub fn list_collector_statuses(&self) -> Result<Vec<CollectorHealth>, DbError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT name, status, last_run_at, message
                 FROM collector_status
                 ORDER BY name ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(CollectorHealth {
                    name: row.get(0)?,
                    status: row.get(1)?,
                    last_run_at: row.get(2)?,
                    message: row.get(3)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
        })
    }

    pub fn insert_managed_firewall_rule(
        &self,
        rule_name: &str,
        app_path: &str,
        direction: &str,
    ) -> Result<i64, DbError> {
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO firewall_rules_managed (
                    rule_name, app_path, direction, action, status, created_at
                ) VALUES (?1, ?2, ?3, 'block', 'active', ?4)
                ON CONFLICT(rule_name) DO UPDATE SET
                    app_path = excluded.app_path,
                    direction = excluded.direction,
                    status = 'active',
                    created_at = excluded.created_at,
                    rolled_back_at = NULL",
                params![rule_name, app_path, direction, now],
            )?;
            let id: i64 = conn.query_row(
                "SELECT id FROM firewall_rules_managed WHERE rule_name = ?1",
                params![rule_name],
                |r| r.get(0),
            )?;
            Ok(id)
        })
    }

    pub fn list_managed_firewall_rules(&self) -> Result<Vec<ManagedFirewallRule>, DbError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, rule_name, app_path, direction, action, status, created_at, rolled_back_at
                 FROM firewall_rules_managed
                 ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(ManagedFirewallRule {
                    id: row.get(0)?,
                    rule_name: row.get(1)?,
                    app_path: row.get(2)?,
                    direction: row.get(3)?,
                    action: row.get(4)?,
                    status: row.get(5)?,
                    created_at: row.get(6)?,
                    rolled_back_at: row.get(7)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
        })
    }

    pub fn get_managed_firewall_rule(&self, id: i64) -> Result<Option<ManagedFirewallRule>, DbError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT id, rule_name, app_path, direction, action, status, created_at, rolled_back_at
                 FROM firewall_rules_managed WHERE id = ?1",
                params![id],
                |row| {
                    Ok(ManagedFirewallRule {
                        id: row.get(0)?,
                        rule_name: row.get(1)?,
                        app_path: row.get(2)?,
                        direction: row.get(3)?,
                        action: row.get(4)?,
                        status: row.get(5)?,
                        created_at: row.get(6)?,
                        rolled_back_at: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(DbError::from)
        })
    }

    pub fn mark_managed_firewall_rule_rolled_back(&self, id: i64) -> Result<(), DbError> {
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE firewall_rules_managed SET status = 'rolled_back', rolled_back_at = ?1 WHERE id = ?2",
                params![now, id],
            )?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_perm(id: &str, cap: &str) -> NewAppPermission {
        NewAppPermission {
            app_identifier: id.to_string(),
            registry_key_name: id.replace('\\', "#"),
            display_name: "TestApp".to_string(),
            app_type: AppType::Win32,
            registry_hive: RegistryHive::Hkcu,
            capability: cap.to_string(),
            current_status: PermissionStatus::Allow,
            is_trusted: false,
            last_checked_at: "2026-12-27T15:00:00Z".to_string(),
        }
    }

    #[test]
    fn primary_flow_schema_seed_and_crud() {
        let db = Database::open_in_memory().expect("open in-memory db");
        let settings = db.get_all_settings().expect("read seeded settings");
        assert_eq!(settings.default_ttl_minutes, 30);
        assert!(settings.notify_on_new_grant);
        assert!(settings.ignore_unmounted_drives);
        assert_eq!(settings.orphan_scan_interval_hours, 24);

        let perm_id = db
            .upsert_permission(&sample_perm(r"C:\Apps\test.exe", "microphone"))
            .expect("insert permission");
        let perms = db.list_permissions().expect("list permissions");
        assert_eq!(perms.len(), 1);
        assert_eq!(perms[0].id, perm_id);
        assert_eq!(perms[0].current_status, PermissionStatus::Allow);

        let lease_id = db
            .create_lease(&NewPermissionLease {
                app_permission_id: perm_id,
                revoke_mode: RevokeMode::Ttl,
                expires_at: Some("2026-12-27T15:30:00Z".to_string()),
                target_pid: None,
                process_name: None,
                created_at: "2026-12-27T15:00:00Z".to_string(),
            })
            .expect("create lease");
        let active = db.list_active_leases().expect("list active leases");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].id, lease_id);

        db.insert_audit_log(&NewAuditLog {
            app_identifier: r"C:\Apps\test.exe".to_string(),
            display_name: "TestApp".to_string(),
            capability: "microphone".to_string(),
            action: AuditAction::GrantDetected,
            details: Some("initial grant".to_string()),
            created_at: "2026-12-27T15:00:00Z".to_string(),
        })
        .expect("insert audit log");
        let logs = db.list_audit_logs(10).expect("list audit logs");
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].action, AuditAction::GrantDetected);
    }

    #[test]
    fn custom_upsert_trusted_and_settings_update() {
        let db = Database::open_in_memory().expect("open in-memory db");
        let id1 = db
            .upsert_permission(&sample_perm(r"C:\Apps\app.exe", "webcam"))
            .expect("first upsert");
        db.set_permission_trusted(id1, true).expect("set trusted");

        let mut updated = sample_perm(r"C:\Apps\app.exe", "webcam");
        updated.current_status = PermissionStatus::Deny;
        updated.display_name = "RenamedApp".to_string();
        let id2 = db.upsert_permission(&updated).expect("second upsert");
        assert_eq!(id1, id2);

        let fetched = db
            .get_permission_by_id(id1)
            .expect("get by id")
            .expect("row exists");
        assert_eq!(fetched.current_status, PermissionStatus::Deny);
        assert_eq!(fetched.display_name, "RenamedApp");
        assert!(fetched.is_trusted);

        db.set_setting("default_ttl_minutes", "15")
            .expect("update setting");
        assert_eq!(
            db.get_setting("default_ttl_minutes").expect("get setting"),
            Some("15".to_string())
        );
    }

    #[test]
    fn edge_cascade_delete_constraints_and_wal_pragma() {
        let db = Database::open_in_memory().expect("open in-memory db");
        let perm_id = db
            .upsert_permission(&sample_perm(r"C:\Apps\gone.exe", "microphone"))
            .expect("insert perm");
        db.create_lease(&NewPermissionLease {
            app_permission_id: perm_id,
            revoke_mode: RevokeMode::OnExit,
            expires_at: None,
            target_pid: Some(4242),
            process_name: Some("gone.exe".to_string()),
            created_at: "2026-12-27T15:00:00Z".to_string(),
        })
        .expect("create lease");
        assert_eq!(db.list_active_leases().expect("before delete").len(), 1);

        let deleted = db.delete_permission(perm_id).expect("delete permission");
        assert_eq!(deleted, 1);
        assert!(db
            .list_active_leases()
            .expect("after cascade delete")
            .is_empty());

        db.with_conn(|conn| {
            let err = conn
                .execute(
                    "INSERT INTO app_permissions (
                        app_identifier, registry_key_name, display_name, app_type,
                        capability, current_status, is_trusted, last_checked_at
                    ) VALUES ('x', 'x', 'x', 'invalid_type', 'mic', 'allow', 0, '2026-01-01')",
                    [],
                )
                .unwrap_err();
            assert!(err.to_string().contains("CHECK constraint failed"));
            Ok(())
        })
        .expect("check constraint test");

        let temp_dir = std::env::temp_dir().join(format!("bakwansec_test_{}", std::process::id()));
        let db_path = temp_dir.join("test.db");
        {
            let file_db = Database::open(&db_path).expect("open file-backed db");
            file_db
                .with_conn(|conn| {
                    let mode: String =
                        conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
                    let fk: i64 =
                        conn.query_row("PRAGMA foreign_keys;", [], |r| r.get(0))?;
                    assert_eq!(mode.to_lowercase(), "wal");
                    assert_eq!(fk, 1);
                    Ok(())
                })
                .expect("verify pragmas");
            drop(file_db);
            // Re-open to verify migration idempotency on existing DB.
            let _reopened = Database::open(&db_path).expect("reopen file-backed db");
        }
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
