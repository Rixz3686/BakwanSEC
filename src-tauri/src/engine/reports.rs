use crate::models::security::{
    ExportResult, Incident, PersistenceItem, ReportFormat, SecurityCheck, SecurityOverview,
};
use chrono::Utc;
use serde::Serialize;
use std::path::Path;

pub struct ReportContext<'a> {
    pub overview: &'a SecurityOverview,
    pub checks: &'a [SecurityCheck],
    pub incidents: &'a [Incident],
    pub persistence: &'a [PersistenceItem],
    pub apps_count: usize,
    pub perms_count: usize,
}

#[derive(Serialize)]
struct JsonReport<'a> {
    generated_at: String,
    overview: &'a SecurityOverview,
    security_checks: &'a [SecurityCheck],
    incidents: &'a [Incident],
    persistence_count: usize,
    applications_count: usize,
    permissions_count: usize,
}

fn csv_escape(s: &str) -> String {
    let escaped = s.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn generate_report_content(format: ReportFormat, ctx: &ReportContext<'_>) -> Result<String, String> {
    match format {
        ReportFormat::Json => serde_json::to_string_pretty(&JsonReport {
            generated_at: Utc::now().to_rfc3339(),
            overview: ctx.overview,
            security_checks: ctx.checks,
            incidents: ctx.incidents,
            persistence_count: ctx.persistence.len(),
            applications_count: ctx.apps_count,
            permissions_count: ctx.perms_count,
        })
        .map_err(|e| e.to_string()),
        ReportFormat::Csv => {
            let mut out = String::from("kind,id,title,status_or_severity,observed_or_evidence,checked_at\n");
            for c in ctx.checks {
                out.push_str(&format!(
                    "security_check,{},{},{},{},{}\n",
                    csv_escape(&c.check_id),
                    csv_escape(&c.title),
                    csv_escape(c.status.as_str()),
                    csv_escape(&c.observed_value),
                    csv_escape(&c.checked_at),
                ));
            }
            for i in ctx.incidents {
                out.push_str(&format!(
                    "incident,{},{},{},{},{}\n",
                    csv_escape(&i.rule_id),
                    csv_escape(&i.title),
                    csv_escape(i.severity.as_str()),
                    csv_escape(&i.evidence),
                    csv_escape(&i.updated_at),
                ));
            }
            Ok(out)
        }
        ReportFormat::Html => {
            let mut rows = String::new();
            for c in ctx.checks {
                rows.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    html_escape(&c.title),
                    html_escape(&c.category),
                    html_escape(c.status.as_str()),
                    html_escape(&c.observed_value),
                ));
            }
            Ok(format!(
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>BakwanSEC Report</title>\
                <style>body{{font-family:Segoe UI,sans-serif;background:#0B1120;color:#e2e8f0;padding:24px}}\
                table{{width:100%;border-collapse:collapse;margin-top:16px}}th,td{{border:1px solid #334155;padding:8px;text-align:left}}\
                th{{background:#111827}}</style></head><body>\
                <h1>BakwanSEC Security Report</h1>\
                <p>Host: {} | OS: {} | Secure: {} | Warning: {} | Critical: {} | Open Incidents: {}</p>\
                <table><thead><tr><th>Check</th><th>Category</th><th>Status</th><th>Observed</th></tr></thead>\
                <tbody>{}</tbody></table></body></html>",
                html_escape(&ctx.overview.hostname),
                html_escape(&ctx.overview.os_version),
                ctx.overview.secure_count,
                ctx.overview.warning_count,
                ctx.overview.critical_count,
                ctx.overview.open_incidents_count,
                rows
            ))
        }
    }
}

pub fn export_report_to_dir(
    dir: &Path,
    format: ReportFormat,
    ctx: &ReportContext<'_>,
) -> Result<ExportResult, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let ext = match format {
        ReportFormat::Json => "json",
        ReportFormat::Csv => "csv",
        ReportFormat::Html => "html",
    };
    let ts = Utc::now().format("%Y%m%d-%H%M%S");
    let path = dir.join(format!("bakwansec-report-{ts}.{ext}"));
    let content = generate_report_content(format, ctx)?;
    let bytes_written = content.len();
    std::fs::write(&path, content).map_err(|e| e.to_string())?;
    Ok(ExportResult {
        path: path.to_string_lossy().into_owned(),
        format,
        bytes_written,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_generator_supports_json_csv_and_html() {
        let overview = SecurityOverview {
            hostname: "HOST1".into(),
            os_version: "Windows 11".into(),
            secure_count: 5,
            warning_count: 1,
            critical_count: 0,
            unknown_count: 0,
            open_incidents_count: 0,
            baselines_modified_count: 0,
            active_leases_count: 0,
            orphaned_permissions_count: 0,
            collectors: vec![],
            last_scan_at: None,
        };
        let ctx = ReportContext {
            overview: &overview,
            checks: &[],
            incidents: &[],
            persistence: &[],
            apps_count: 10,
            perms_count: 4,
        };
        let json = generate_report_content(ReportFormat::Json, &ctx).unwrap();
        assert!(json.contains("\"hostname\": \"HOST1\""));
        let csv = generate_report_content(ReportFormat::Csv, &ctx).unwrap();
        assert!(csv.starts_with("kind,id,title"));
        let html = generate_report_content(ReportFormat::Html, &ctx).unwrap();
        assert!(html.contains("BakwanSEC Security Report"));
    }
}
