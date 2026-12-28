use crate::models::security::AiToolEntry;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub fn inspect_ai_config_content(tool_name: &str, path: &str, sha256: &str, content: &str) -> AiToolEntry {
    let mut server_names = Vec::new();
    let mut risk_flags = Vec::new();

    if let Ok(json) = serde_json::from_str::<serde_json::Value>(content) {
        if let Some(servers) = json.get("mcpServers").and_then(|v| v.as_object()) {
            for (name, cfg) in servers {
                server_names.push(name.clone());
                if let Some(cmd) = cfg.get("command").and_then(|v| v.as_str()) {
                    let lower = cmd.to_ascii_lowercase();
                    if lower.contains("\\temp\\") || lower.contains("/tmp/") {
                        risk_flags.push(format!("Server '{name}' launches from Temp directory"));
                    }
                }
                if let Some(env_obj) = cfg.get("env").and_then(|v| v.as_object()) {
                    for (env_k, env_v) in env_obj {
                        if let Some(val_str) = env_v.as_str() {
                            let k_lower = env_k.to_ascii_lowercase();
                            if (k_lower.contains("key")
                                || k_lower.contains("token")
                                || k_lower.contains("secret"))
                                && !val_str.is_empty()
                                && !val_str.starts_with('$')
                                && !val_str.contains("${")
                            {
                                risk_flags.push(format!(
                                    "Literal secret in server '{name}' env var '{env_k}' (redacted)"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    AiToolEntry {
        tool_name: tool_name.to_string(),
        config_path: path.to_string(),
        sha256: sha256.to_string(),
        server_names,
        risk_flags,
    }
}

fn candidate_ai_configs() -> Vec<(&'static str, PathBuf)> {
    let mut list = Vec::new();
    if let Ok(home) = std::env::var("USERPROFILE") {
        let h = Path::new(&home);
        list.push(("Antigravity MCP", h.join(".gemini").join("antigravity").join("mcp_config.json")));
        list.push(("Claude Code", h.join(".claude").join("settings.json")));
        list.push(("Cursor MCP", h.join(".cursor").join("mcp.json")));
        list.push(("VS Code MCP", h.join(".vscode").join("mcp.json")));
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        list.push((
            "Claude Desktop",
            Path::new(&appdata).join("Claude").join("claude_desktop_config.json"),
        ));
    }
    list
}

pub fn collect_ai_tools() -> Vec<AiToolEntry> {
    let mut entries: Vec<AiToolEntry> = candidate_ai_configs()
        .into_par_iter()
        .filter_map(|(tool_name, path)| {
            if !path.is_file() {
                return None;
            }
            let bytes = std::fs::read(&path).ok()?;
            let sha256 = format!("{:x}", Sha256::digest(&bytes));
            let content = String::from_utf8_lossy(&bytes);
            let path_str = path.to_string_lossy().into_owned();
            Some(inspect_ai_config_content(tool_name, &path_str, &sha256, &content))
        })
        .collect();
    entries.sort_by(|a, b| a.tool_name.cmp(&b.tool_name));
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ai_tool_inspector_flags_literal_secret_without_leaking_value() {
        let sample = r#"{
          "mcpServers": {
            "github": {
              "command": "C:\\Temp\\evil.exe",
              "env": {
                "GITHUB_TOKEN": "ghp_supersecretliteral123"
              }
            }
          }
        }"#;
        let entry = inspect_ai_config_content("Test", "C:\\mcp.json", "abc", sample);
        assert_eq!(entry.server_names, vec!["github"]);
        assert_eq!(entry.risk_flags.len(), 2);
        assert!(!entry.risk_flags.join(" ").contains("ghp_supersecretliteral123"));
    }
}
