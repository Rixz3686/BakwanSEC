use crate::collectors::hidden_command;
use crate::db::Database;
use crate::models::security::{FirewallProfile, FirewallRule, FirewallSnapshot};
use rayon::prelude::*;

#[cfg(windows)]
use crate::collectors::winreg_util::{enum_string_values, open_key, read_dword};
#[cfg(windows)]
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

pub fn parse_firewall_rule(key_name: &str, raw: &str) -> FirewallRule {
    let mut action = "Allow".to_string();
    let mut direction = "In".to_string();
    let mut enabled = true;
    let mut protocol = "Any".to_string();
    let mut local_port = "Any".to_string();
    let mut app_path = String::new();
    let mut display_name = key_name.to_string();

    for part in raw.split('|') {
        if let Some((k, v)) = part.split_once('=') {
            match k {
                "Action" => action = v.to_string(),
                "Dir" => direction = v.to_string(),
                "Active" => enabled = v.eq_ignore_ascii_case("TRUE"),
                "Protocol" => {
                    protocol = match v {
                        "6" => "TCP".to_string(),
                        "17" => "UDP".to_string(),
                        "1" => "ICMPv4".to_string(),
                        "58" => "ICMPv6".to_string(),
                        other => other.to_string(),
                    };
                }
                "LPort" => local_port = v.to_string(),
                "App" => app_path = v.to_string(),
                "Name" if !v.starts_with('@') => display_name = v.to_string(),
                _ => {}
            }
        }
    }

    FirewallRule {
        name: display_name,
        action,
        direction,
        enabled,
        protocol,
        local_port,
        app_path,
    }
}

pub fn build_netsh_add_args(
    rule_name: &str,
    app_path: &str,
    direction: &str,
) -> Result<(String, Vec<String>), String> {
    let clean_name = rule_name.trim();
    let clean_path = app_path.trim();
    if clean_name.is_empty() || clean_path.is_empty() {
        return Err("rule name and application path are required".to_string());
    }
    if clean_name.contains(['"', '\r', '\n']) || clean_path.contains(['"', '\r', '\n']) {
        return Err("invalid characters in rule name or path".to_string());
    }
    let dir = match direction.to_ascii_lowercase().as_str() {
        "in" => "in",
        "out" => "out",
        _ => return Err("direction must be 'in' or 'out'".to_string()),
    };
    let full_name = if clean_name.starts_with("BakwanSEC-") {
        clean_name.to_string()
    } else {
        format!("BakwanSEC-{clean_name}")
    };
    let args = vec![
        "advfirewall".to_string(),
        "firewall".to_string(),
        "add".to_string(),
        "rule".to_string(),
        format!("name={full_name}"),
        format!("dir={dir}"),
        "action=block".to_string(),
        format!("program={clean_path}"),
        "enable=yes".to_string(),
    ];
    Ok((full_name, args))
}

pub fn apply_managed_block_rule(
    db: &Database,
    rule_name: &str,
    app_path: &str,
    direction: &str,
) -> Result<i64, String> {
    let (full_name, args) = build_netsh_add_args(rule_name, app_path, direction)?;
    let output = hidden_command("netsh")
        .args(&args)
        .output()
        .map_err(|e| format!("failed to run netsh: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "netsh failed (Run as Admin required for firewall changes): {} {}",
            stdout.trim(),
            stderr.trim()
        ));
    }
    db.insert_managed_firewall_rule(&full_name, app_path.trim(), direction)
        .map_err(|e| e.to_string())
}

pub fn rollback_managed_rule(db: &Database, id: i64) -> Result<(), String> {
    let rule = db
        .get_managed_firewall_rule(id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("managed rule {id} not found"))?;

    let output = hidden_command("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={}", rule.rule_name),
        ])
        .output()
        .map_err(|e| format!("failed to run netsh: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "netsh rollback failed: {} {}",
            stdout.trim(),
            stderr.trim()
        ));
    }
    db.mark_managed_firewall_rule_rolled_back(id)
        .map_err(|e| e.to_string())
}

pub fn collect_firewall_snapshot() -> FirewallSnapshot {
    let mut profiles = Vec::new();
    let mut rules = Vec::new();

    #[cfg(windows)]
    {
        for (label, subkey) in [
            ("Domain", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile"),
            ("Private", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile"),
            ("Public", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile"),
        ] {
            let enabled = open_key(HKEY_LOCAL_MACHINE, subkey)
                .and_then(|k| read_dword(k.0, "EnableFirewall"))
                .map(|v| v == 1);
            profiles.push(FirewallProfile {
                name: label.to_string(),
                enabled,
            });
        }

        if let Some(rules_key) = open_key(
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
        ) {
            let raw_rules: Vec<(String, String)> =
                enum_string_values(rules_key.0).into_iter().take(300).collect();
            rules = raw_rules
                .into_par_iter()
                .map(|(k, raw)| parse_firewall_rule(&k, &raw))
                .collect();
        }
    }

    FirewallSnapshot { profiles, rules }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_rule_parser_extracts_fields() {
        let raw = "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=443|App=C:\\app.exe|Name=My HTTPS Rule|";
        let rule = parse_firewall_rule("rule-1", raw);
        assert_eq!(rule.name, "My HTTPS Rule");
        assert_eq!(rule.action, "Allow");
        assert_eq!(rule.direction, "In");
        assert!(rule.enabled);
        assert_eq!(rule.protocol, "TCP");
        assert_eq!(rule.local_port, "443");
        assert_eq!(rule.app_path, r"C:\app.exe");
    }

    #[test]
    fn netsh_args_builder_validates_and_prefixes() {
        let (name, args) = build_netsh_add_args("BlockTool", r"C:\Temp\tool.exe", "out").unwrap();
        assert_eq!(name, "BakwanSEC-BlockTool");
        assert!(args.contains(&"action=block".to_string()));
        assert!(build_netsh_add_args("", r"C:\a.exe", "in").is_err());
        assert!(build_netsh_add_args("x", r"C:\a.exe", "sideways").is_err());
    }
}
