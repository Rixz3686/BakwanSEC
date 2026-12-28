use crate::db::Database;
use crate::models::security::{
    AiToolEntry, BaselineStatus, CheckStatus, FileBaseline, Incident, IncidentConfidence,
    IncidentSeverity, NewIncident, PersistenceItem, SecurityCheck,
};

pub fn evaluate_incidents(
    db: &Database,
    checks: &[SecurityCheck],
    persistence: &[PersistenceItem],
    baselines: &[FileBaseline],
    ai_tools: &[AiToolEntry],
) -> Result<Vec<Incident>, String> {
    for check in checks.iter().filter(|c| c.status == CheckStatus::Critical) {
        db.upsert_open_incident(&NewIncident {
            rule_id: format!("posture_{}", check.check_id),
            title: format!("Critical Posture: {}", check.title),
            severity: IncidentSeverity::Critical,
            confidence: IncidentConfidence::High,
            summary: check.explanation.clone(),
            evidence: format!("Observed: {} | Expected: {}", check.observed_value, check.expected_value),
            recommendation: check.recommendation.clone(),
        })
        .map_err(|e| e.to_string())?;
    }

    for base in baselines.iter().filter(|b| b.status != BaselineStatus::Baseline) {
        let severity = if base.status == BaselineStatus::Missing {
            IncidentSeverity::High
        } else {
            IncidentSeverity::Medium
        };
        db.upsert_open_incident(&NewIncident {
            rule_id: format!("fim_{}", base.id),
            title: format!("File Integrity Alert: {}", base.path),
            severity,
            confidence: IncidentConfidence::High,
            summary: format!("Monitored file status changed to {}.", base.status.as_str()),
            evidence: format!("Baseline SHA-256: {} | Current: {}", base.sha256, base.last_hash),
            recommendation: "Inspect recent changes to this file and re-baseline only if expected.".to_string(),
        })
        .map_err(|e| e.to_string())?;
    }

    for item in persistence.iter().filter(|p| p.risk_level == "high") {
        db.upsert_open_incident(&NewIncident {
            rule_id: format!("persistence_{}_{}", item.scope, item.name),
            title: format!("High-Risk Persistence: {}", item.name),
            severity: IncidentSeverity::High,
            confidence: IncidentConfidence::Medium,
            summary: item
                .risk_reason
                .clone()
                .unwrap_or_else(|| "Suspicious startup command detected.".to_string()),
            evidence: format!("Mechanism: {} | Command: {}", item.mechanism, item.command),
            recommendation: "Verify the publisher and disable the startup entry if unauthorized.".to_string(),
        })
        .map_err(|e| e.to_string())?;
    }

    for tool in ai_tools.iter().filter(|t| !t.risk_flags.is_empty()) {
        db.upsert_open_incident(&NewIncident {
            rule_id: format!("ai_tool_{}", tool.tool_name),
            title: format!("AI Tool Config Risk: {}", tool.tool_name),
            severity: IncidentSeverity::Medium,
            confidence: IncidentConfidence::High,
            summary: format!("{} configuration warning(s) found.", tool.risk_flags.len()),
            evidence: format!("{} ({})", tool.config_path, tool.risk_flags.join("; ")),
            recommendation: "Move literal secrets to environment references and verify MCP server paths.".to_string(),
        })
        .map_err(|e| e.to_string())?;
    }

    db.list_incidents().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlation_creates_and_deduplicates_incidents() {
        let db = Database::open_in_memory().unwrap();
        let checks = vec![SecurityCheck {
            check_id: "uac_enabled".into(),
            title: "UAC".into(),
            category: "Privilege".into(),
            status: CheckStatus::Critical,
            observed_value: "0".into(),
            expected_value: "1".into(),
            explanation: "UAC disabled".into(),
            risk: "High".into(),
            recommendation: "Enable UAC".into(),
            checked_at: "2026-12-27T10:00:00Z".into(),
        }];

        let first = evaluate_incidents(&db, &checks, &[], &[], &[]).unwrap();
        assert_eq!(first.len(), 1);
        let second = evaluate_incidents(&db, &checks, &[], &[], &[]).unwrap();
        assert_eq!(second.len(), 1);
    }
}
