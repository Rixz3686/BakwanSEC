<p align="center">
  <img src="public/logo.png" alt="BakwanSEC Logo" width="128" />
</p>

<h1 align="center">BakwanSEC</h1>

<p align="center">
  <strong>Local-First Windows Security, Privacy & System Optimization Suite</strong><br/>
  Built with Tauri v2, Rust, React, TypeScript, Tailwind CSS v4, and SQLite. Zero telemetry.
</p>

---

## Key Features

### Observation & Posture
- **Security Overview**: Unified health dashboard summarizing posture checks, open incidents, ConsentStore grants, active leases, and recent audit activity.
- **Security Posture**: Native Windows Registry and Win32 posture checks (UAC, Windows Firewall profiles, Defender Real-Time Protection, BitLocker, SMBv1, RDP/NLA, Secure Boot, PowerShell execution policy, LSA protection).
- **Incidents**: Automated rule correlation and deduplication for suspicious persistence, tampered file baselines, untrusted permission grants, and AI config risks.

### System & Network
- **Applications Inventory**: Parallelized HKCU/HKLM (32-bit & 64-bit) installed software inventory with publisher, version, and install location details.
- **Processes**: Low-overhead process monitor with sensitive CLI argument redaction and on-demand `WinVerifyTrust` Authenticode signature verification.
- **Network Monitor**: Real-time TCP/UDP endpoint tracking with offline CIDR geo-classification and interactive SVG world map (no external IP lookup APIs).
- **File Integrity (FIM)**: Hardware-accelerated SHA-256 baseline hashing and verification for critical files.
- **Persistence Audit**: Multi-threaded inspection of HKCU/HKLM Run keys, Startup folders, and Scheduled Tasks with risk flagging.
- **AI Tools Audit**: Scans local MCP/AI client configs (Antigravity, Claude, Cursor, VS Code) for literal secrets and unsafe temp-directory launchers without leaking secret values.

### Controls & Privacy
- **Privacy Permissions**: Monitors Windows `CapabilityAccessManager\ConsentStore` (HKCU/HKLM) with live `RegNotifyChangeKeyValue` watching, one-click revoke, orphan cleanup, and **TTL / On-Exit Auto-Revoke Leases**.
- **Firewall Manager**: Inspects Windows Firewall profiles/rules and applies reversible `netsh advfirewall` block rules with DB-tracked rollback.
- **Reports**: Exports local security snapshots to JSON, CSV, or HTML.

### Maintenance & Optimization
- **Deep Clean**: Parallelized Windows temp, browser/system cache cleanup, and project cache scanner (`node_modules`, `target`, `.venv`, etc.) with safe path validation.
- **Win Debloat**: Curated Windows debloat & telemetry-hardening tweaks with automatic JSON backup and one-click revert.
- **Memory Killer**: Native `NtSetSystemInformation` memory list trimming (working sets, system file cache, standby lists, modified page list) with opt-in threshold auto-clean and live **Memory & Disk System Tray** status tooltip.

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
- **100% Local-First**: All scans, baselines, leases, and audit logs stay in local SQLite (`bakwansec.db`).
- **Zero Telemetry**: No analytics, no cloud sync, and no external IP lookups.
- **Explicit Approval Gates**: Destructive actions (firewall rules, debloat, deep clean, memory purge) require explicit user action.

---

## License

Licensed under the **GNU General Public License v3.0**, see [LICENSE](LICENSE) for full details.
