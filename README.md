<p align="center">
  <img src="public/logo.png" alt="BakwanSEC Logo" width="128" />
</p>

<h1 align="center">BakwanSEC</h1>

<p align="center">
  <strong>Local-First Windows Security, Privacy & System Optimization Suite (v1.1.2)</strong><br/>
  Built with Tauri v2, Rust, React, TypeScript, Tailwind CSS v4, and SQLite. Zero telemetry.
</p>

---

## Key Features

### Observation & Posture
- **Security Overview**: Unified health dashboard summarizing posture checks, open incidents, ConsentStore grants, active leases, and recent audit activity.
- **Security Posture**: Native Windows Registry and Win32 posture checks (UAC, Windows Firewall profiles, Defender Real-Time Protection, BitLocker, SMBv1, RDP/NLA, Secure Boot, PowerShell execution policy, LSA protection).
- **Incidents**: Automated rule correlation and deduplication for suspicious persistence, untrusted permission grants, and AI config risks.

### System & Network
- **Applications Inventory**: Parallelized HKCU/HKLM (32-bit & 64-bit) and MSIX/Store installed software inventory with deduplication, full install path resolution, and one-click path copy.
- **Processes**: Low-overhead process monitor with direct Stop/Terminate control (critical-PID guarded), sensitive CLI argument redaction, and on-demand `WinVerifyTrust` Authenticode signature verification.
- **Network Monitor**: Real-time TCP/UDP endpoint tracking with offline CIDR geo-classification and interactive SVG world map (no external IP lookup APIs).
- **Persistence Audit**: Multi-threaded inspection of HKCU/HKLM Run keys, Startup folders, and Scheduled Tasks with risk flagging.
- **AI Tools Audit**: Inspects 25+ local MCP/AI client configs (JSON & TOML across Antigravity, Gemini CLI, Claude, Codex, Cursor, Windsurf, VS Code, Cline, Roo Code, OpenCode, Continue, Goose, LM Studio, Jan, Trae, Zed, Copilot) plus CLI/desktop discovery, secret-value safe flagging, and one-click path copy.

### Controls & Privacy
- **Privacy Permissions**: Monitors Windows `CapabilityAccessManager\ConsentStore` (HKCU/HKLM) with live `RegNotifyChangeKeyValue` watching, one-click revoke with immediate active UWP/Win32 process termination, orphan cleanup, and **TTL / On-Exit Auto-Revoke Leases**.
- **Firewall Manager**: Complete Windows Firewall & Policy store rule inspection with filters, direct Enable/Disable/Delete controls, and reversible `netsh advfirewall` block rules with DB-tracked rollback.
- **Reports**: Exports local security snapshots to JSON, CSV, or HTML.

### Maintenance, Runtime & Optimization
- **Deep Clean**: Parallelized Windows temp, browser/system cache cleanup, inline progress tracking, and project cache scanner (`node_modules`, `target`, `.venv`, etc.) with safe path validation.
- **Win Debloat**: Curated Windows debloat & telemetry-hardening tweaks with single-process batched PowerShell Appx removal, automatic JSON backup, and one-click revert.
- **Memory Killer**: Native `NtSetSystemInformation` memory list trimming (working sets, system file cache, standby lists, modified page list) with opt-in threshold auto-clean and live **Memory & Disk System Tray** tooltip.
- **Single-Instance & Low-RAM Tray Mode**: Native Win32 single-instance lock, `--minimized` auto-startup tray boot without spawning WebView2 until opened, lowered SQLite memory budget (`mmap_size = 4 MB`, `cache_size = 1 MB`), and automatic working-set + `sysinfo` cache trimming when closed to tray.

---

## Download & Installation

Pre-built Windows installers (`.exe` NSIS setup, `.msi`, and portable executable) are published on the [GitHub Releases](https://github.com/Rixz3686/BakwanSEC/releases) page.

---

## Build from Source

### Prerequisites
- [Rust](https://www.rust-lang.org/tools/install) (stable toolchain)
- [Bun](https://bun.sh/) (or Node.js)
- Windows 10 / 11 (x64) with WebView2 Runtime

### Commands
```bash
bun install
bun run tauri dev      # Development mode
bun run tauri build    # Production release & Windows installers
```

---

## Security & Privacy Guarantees
- **100% Local-First**: All scans, leases, debloat backups, and audit logs stay in local SQLite (`bakwansec.db`).
- **Zero Telemetry**: No analytics, no cloud sync, and no external IP lookups.
- **Explicit Approval Gates**: Destructive actions (firewall rules, debloat, deep clean, memory purge, process stop) require explicit user action.

---

## License

Licensed under the **GNU General Public License v3.0**, see [LICENSE](LICENSE) for full details.
