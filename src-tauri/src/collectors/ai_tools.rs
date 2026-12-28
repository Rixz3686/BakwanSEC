use crate::models::security::AiToolEntry;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn inspect_server_map(
    servers: &serde_json::Map<String, serde_json::Value>,
    server_names: &mut Vec<String>,
    risk_flags: &mut Vec<String>,
) {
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

pub fn inspect_ai_config_content(tool_name: &str, path: &str, sha256: &str, content: &str) -> AiToolEntry {
    let mut server_names = Vec::new();
    let mut risk_flags = Vec::new();

    if path.to_ascii_lowercase().ends_with(".toml") {
        let mut current_server: Option<String> = None;
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let inner = &line[1..line.len() - 1];
                if let Some(rest) = inner.strip_prefix("mcp_servers.") {
                    let name = rest.split('.').next().unwrap_or(rest).trim_matches('"').to_string();
                    if !name.is_empty() && !server_names.contains(&name) {
                        server_names.push(name.clone());
                    }
                    current_server = Some(name);
                } else {
                    current_server = None;
                }
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let k_lower = k.trim().to_ascii_lowercase();
                let v_trim = v.trim().trim_matches('"').trim_matches('\'');
                if (k_lower.contains("key") || k_lower.contains("token") || k_lower.contains("secret"))
                    && !v_trim.is_empty()
                    && !v_trim.starts_with('$')
                    && !v_trim.contains("${")
                {
                    let label = current_server.as_deref().unwrap_or("config");
                    risk_flags.push(format!(
                        "Literal secret in '{label}' key '{}' (redacted)",
                        k.trim()
                    ));
                }
            }
        }
    } else if let Ok(json) = serde_json::from_str::<serde_json::Value>(content) {
        if let Some(servers) = json.get("mcpServers").and_then(|v| v.as_object()) {
            inspect_server_map(servers, &mut server_names, &mut risk_flags);
        }
        if let Some(servers) = json.get("servers").and_then(|v| v.as_object()) {
            inspect_server_map(servers, &mut server_names, &mut risk_flags);
        }
        if let Some(servers) = json
            .get("mcp")
            .and_then(|m| m.get("servers"))
            .and_then(|v| v.as_object())
        {
            inspect_server_map(servers, &mut server_names, &mut risk_flags);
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
        list.push(("Gemini CLI", h.join(".gemini").join("settings.json")));
        list.push(("Claude Code", h.join(".claude").join("settings.json")));
        list.push(("Claude Code (User)", h.join(".claude.json")));
        list.push(("OpenAI Codex CLI", h.join(".codex").join("config.toml")));
        list.push(("OpenAI Codex CLI (JSON)", h.join(".codex").join("config.json")));
        list.push(("Cursor MCP", h.join(".cursor").join("mcp.json")));
        list.push(("Windsurf MCP", h.join(".codeium").join("windsurf").join("mcp_config.json")));
        list.push(("VS Code MCP (Workspace)", h.join(".vscode").join("mcp.json")));
        list.push(("OpenCode", h.join(".config").join("opencode").join("opencode.json")));
        list.push(("OpenCode (Home)", h.join(".opencode.json")));
        list.push(("Continue.dev", h.join(".continue").join("config.json")));
        list.push(("Continue.dev (YAML)", h.join(".continue").join("config.yaml")));
        list.push(("Goose CLI", h.join(".config").join("goose").join("config.yaml")));
        list.push(("LM Studio MCP", h.join(".lmstudio").join("mcp.json")));
        list.push(("GitHub Copilot CLI", h.join(".copilot").join("mcp-config.json")));
        list.push(("GitHub Copilot", h.join(".config").join("github-copilot").join("apps.json")));
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        let a = Path::new(&appdata);
        list.push(("Claude Desktop", a.join("Claude").join("claude_desktop_config.json")));
        list.push(("VS Code MCP", a.join("Code").join("User").join("mcp.json")));
        list.push(("VS Code Insiders MCP", a.join("Code - Insiders").join("User").join("mcp.json")));
        list.push((
            "Cline (VS Code)",
            a.join("Code")
                .join("User")
                .join("globalStorage")
                .join("saoudrizwan.claude-dev")
                .join("settings")
                .join("cline_mcp_settings.json"),
        ));
        list.push((
            "Roo Code (VS Code)",
            a.join("Code")
                .join("User")
                .join("globalStorage")
                .join("rooveterinaryinc.roo-cline")
                .join("settings")
                .join("cline_mcp_settings.json"),
        ));
        list.push(("Cursor Settings", a.join("Cursor").join("User").join("settings.json")));
        list.push(("Windsurf Settings", a.join("Windsurf").join("User").join("settings.json")));
        list.push(("Trae MCP", a.join("Trae").join("User").join("mcp.json")));
        list.push(("Zed Editor", a.join("Zed").join("settings.json")));
        list.push(("Goose Desktop", a.join("Block").join("goose").join("config").join("config.yaml")));
        list.push(("Jan AI", a.join("Jan").join("data").join("settings.json")));
    }
    list
}

fn discover_installed_ai_binaries() -> Vec<(&'static str, PathBuf)> {
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !dir.as_os_str().is_empty() {
                search_dirs.push(dir);
            }
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        search_dirs.push(Path::new(&appdata).join("npm"));
    }
    if let Ok(home) = std::env::var("USERPROFILE") {
        let h = Path::new(&home);
        search_dirs.push(h.join(".cargo").join("bin"));
        search_dirs.push(h.join(".local").join("bin"));
    }

    let cli_candidates: &[(&str, &str)] = &[
        ("claude", "Claude Code (CLI)"),
        ("codex", "OpenAI Codex (CLI)"),
        ("gemini", "Gemini CLI"),
        ("ollama", "Ollama (CLI)"),
        ("opencode", "OpenCode (CLI)"),
        ("aider", "Aider (CLI)"),
        ("goose", "Goose (CLI)"),
        ("agy", "Antigravity (CLI)"),
        ("cursor", "Cursor (CLI)"),
        ("windsurf", "Windsurf (CLI)"),
        ("trae", "Trae (CLI)"),
        ("lms", "LM Studio (CLI)"),
        ("qwen", "Qwen Code (CLI)"),
        ("kiro-cli", "Kiro (CLI)"),
    ];
    let exts = ["exe", "cmd", "bat"];

    let mut found = Vec::new();
    let mut seen_names = HashSet::new();

    for dir in search_dirs {
        if !dir.is_dir() {
            continue;
        }
        for (bin, label) in cli_candidates {
            if seen_names.contains(*label) {
                continue;
            }
            for ext in exts {
                let candidate = dir.join(format!("{bin}.{ext}"));
                if candidate.is_file() {
                    seen_names.insert(*label);
                    found.push((*label, candidate));
                    break;
                }
            }
        }
    }

    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let l = Path::new(&local);
        let app_candidates: &[(&str, PathBuf)] = &[
            ("Ollama (App)", l.join("Programs").join("Ollama").join("ollama app.exe")),
            ("LM Studio (App)", l.join("Programs").join("LM Studio").join("LM Studio.exe")),
            ("Jan (App)", l.join("Programs").join("jan").join("Jan.exe")),
            ("Claude Desktop (App)", l.join("AnthropicClaude").join("claude.exe")),
            ("Cursor (App)", l.join("Programs").join("cursor").join("Cursor.exe")),
            ("Windsurf (App)", l.join("Programs").join("windsurf").join("Windsurf.exe")),
            ("Antigravity (App)", l.join("Programs").join("Antigravity").join("Antigravity.exe")),
            ("Trae (App)", l.join("Programs").join("Trae").join("Trae.exe")),
            ("Zed (App)", l.join("Programs").join("Zed").join("Zed.exe")),
            ("AnythingLLM (App)", l.join("Programs").join("anythingllm-desktop").join("AnythingLLM.exe")),
            ("GPT4All (App)", l.join("Programs").join("GPT4All").join("bin").join("chat.exe")),
        ];
        for (label, path) in app_candidates {
            if path.is_file() {
                found.push((*label, path.clone()));
            }
        }
    }

    found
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

    let bin_entries: Vec<AiToolEntry> = discover_installed_ai_binaries()
        .into_par_iter()
        .map(|(tool_name, path)| {
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let sha256 = if size > 0 && size <= 8 * 1024 * 1024 {
                std::fs::read(&path)
                    .map(|b| format!("{:x}", Sha256::digest(&b)))
                    .unwrap_or_else(|_| "installed".to_string())
            } else {
                format!("installed ({} MB)", size / (1024 * 1024))
            };
            AiToolEntry {
                tool_name: tool_name.to_string(),
                config_path: path.to_string_lossy().into_owned(),
                sha256,
                server_names: Vec::new(),
                risk_flags: Vec::new(),
            }
        })
        .collect();

    entries.extend(bin_entries);

    let mut seen_paths = HashSet::new();
    entries.retain(|e| seen_paths.insert(e.config_path.to_ascii_lowercase()));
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

    #[test]
    fn ai_tool_inspector_parses_vscode_servers_and_codex_toml() {
        let vscode = r#"{ "servers": { "playwright": { "command": "npx" } } }"#;
        let v_entry = inspect_ai_config_content("VS Code", "C:\\mcp.json", "1", vscode);
        assert_eq!(v_entry.server_names, vec!["playwright"]);

        let toml = "[mcp_servers.context7]\ncommand = \"npx\"\n";
        let t_entry = inspect_ai_config_content("Codex", "C:\\config.toml", "2", toml);
        assert_eq!(t_entry.server_names, vec!["context7"]);
    }
}
