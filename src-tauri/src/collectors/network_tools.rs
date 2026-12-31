use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(windows)]
use crate::collectors::run_hidden_cmd;
#[cfg(windows)]
use crate::collectors::winreg_util::{delete_value, enum_subkeys, open_key, read_dword, write_dword};
#[cfg(windows)]
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkAdapterInfo {
    pub name: String,
    pub description: String,
    pub status: String,
    pub ipv4_dns: Vec<String>,
    pub ipv6_dns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkTweakInfo {
    pub id: String,
    pub title: String,
    pub description: String,
    pub applied: bool,
    pub requires_admin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkToolsSnapshot {
    pub adapters: Vec<NetworkAdapterInfo>,
    pub tweaks: Vec<NetworkTweakInfo>,
    pub is_admin: bool,
}

pub fn validate_adapter_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Invalid adapter name".to_string());
    }
    if trimmed.contains(['"', '&', '|', ';', '`', '$', '\r', '\n']) {
        return Err("Adapter name contains disallowed characters".to_string());
    }
    Ok(trimmed.to_string())
}

pub fn validate_ipv4_list(ips: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for raw in ips {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        s.parse::<Ipv4Addr>()
            .map_err(|_| format!("Invalid IPv4 address: {s}"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

pub fn validate_ipv6_list(ips: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for raw in ips {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        s.parse::<Ipv6Addr>()
            .map_err(|_| format!("Invalid IPv6 address: {s}"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

#[cfg(windows)]
fn collect_adapters() -> Vec<NetworkAdapterInfo> {
    let ps = r#"
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -or $_.PhysicalMediaType -ne 'Unspecified' } | Select-Object Name, InterfaceDescription, Status, InterfaceIndex
$result = @()
foreach ($a in $adapters) {
  $v4 = (Get-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
  $v6 = (Get-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses
  $result += [PSCustomObject]@{
    name = [string]$a.Name
    description = [string]$a.InterfaceDescription
    status = [string]$a.Status
    ipv4_dns = @($v4 | Where-Object { $_ })
    ipv6_dns = @($v6 | Where-Object { $_ })
  }
}
$result | ConvertTo-Json -Compress -Depth 4
"#;
    let Ok((0, out)) = run_hidden_cmd(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", ps],
    ) else {
        return Vec::new();
    };
    let trimmed = out.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<NetworkAdapterInfo>>(trimmed).unwrap_or_default()
    } else if trimmed.starts_with('{') {
        serde_json::from_str::<NetworkAdapterInfo>(trimmed)
            .map(|a| vec![a])
            .unwrap_or_default()
    } else {
        Vec::new()
    }
}

#[cfg(windows)]
fn read_hklm_dword(subkey: &str, name: &str) -> Option<u32> {
    let key = open_key(HKEY_LOCAL_MACHINE, subkey)?;
    read_dword(key.0, name)
}

#[cfg(windows)]
fn collect_network_tweaks() -> Vec<NetworkTweakInfo> {
    let throttling_off = read_hklm_dword(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
        "NetworkThrottlingIndex",
    ) == Some(0xFFFF_FFFF);

    let p2p_off = read_hklm_dword(
        r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
        "DODownloadMode",
    ) == Some(0);

    let netbios_p2p = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters",
        "NodeType",
    ) == Some(2);

    let tcp_global = run_hidden_cmd("netsh.exe", &["int", "tcp", "show", "global"])
        .map(|(_, s)| s.to_ascii_lowercase())
        .unwrap_or_default();
    let tcp_supp = run_hidden_cmd("netsh.exe", &["int", "tcp", "show", "supplemental"])
        .map(|(_, s)| s.to_ascii_lowercase())
        .unwrap_or_default();
    let rss_on = tcp_global.contains("receive-side scaling state") && tcp_global.contains("enabled");
    let ecn_on = tcp_global.contains("ecn capability") && tcp_global.contains("enabled");
    let ctcp_on = tcp_supp.contains("ctcp") || tcp_global.contains("ctcp");

    let nagle_off = open_key(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
    )
    .map(|k| {
        enum_subkeys(k.0).into_iter().any(|sub| {
            let path = format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{sub}");
            read_hklm_dword(&path, "TcpAckFrequency") == Some(1)
        })
    })
    .unwrap_or(false);

    let ipv6_off = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters",
        "DisabledComponents",
    )
    .map(|v| v >= 0xFF)
    .unwrap_or(false);

    let hotspot20_off = read_hklm_dword(
        r"SOFTWARE\Microsoft\WlanSvc\AnqpCache",
        "OsuRegistrationStatus",
    ) == Some(0);

    vec![
        NetworkTweakInfo {
            id: "network-throttling".into(),
            title: "Disable Network Throttling".into(),
            description: "Sets NetworkThrottlingIndex=0xFFFFFFFF to prevent multimedia packet throttling.".into(),
            applied: throttling_off,
            requires_admin: true,
        },
        NetworkTweakInfo {
            id: "nagle".into(),
            title: "Disable Nagle's Algorithm".into(),
            description: "Sets TcpAckFrequency=1 and TCPNoDelay=1 across network interfaces for lower latency.".into(),
            applied: nagle_off,
            requires_admin: true,
        },
        NetworkTweakInfo {
            id: "p2p-delivery".into(),
            title: "Disable Windows Update P2P".into(),
            description: "Sets Delivery Optimization DODownloadMode=0 (HTTP only, no peer sharing).".into(),
            applied: p2p_off,
            requires_admin: true,
        },
        NetworkTweakInfo {
            id: "rss".into(),
            title: "Enable Receive-Side Scaling (RSS)".into(),
            description: "Distributes network receive processing across multiple CPU cores.".into(),
            applied: rss_on,
            requires_admin: true,
        },
        NetworkTweakInfo {
            id: "ecn".into(),
            title: "Enable ECN Capability".into(),
            description: "Enables Explicit Congestion Notification for lower packet-drop latency.".into(),
            applied: ecn_on,
            requires_admin: true,
        },
        NetworkTweakInfo {
            id: "congestion".into(),
            title: "Enable CTCP Congestion Provider".into(),
            description: "Sets TCP supplemental congestionprovider=ctcp for internet templates.".into(),
            applied: ctcp_on,
            requires_admin: true,
        },
        NetworkTweakInfo {
            id: "ipv6".into(),
            title: "Disable IPv6".into(),
            description: "Sets Tcpip6 DisabledComponents=0xFF on all interfaces.".into(),
            applied: ipv6_off,
            requires_admin: true,
        },
        NetworkTweakInfo {
            id: "hotspot20".into(),
            title: "Disable Hotspot 2.0".into(),
            description: "Disables WlanSvc AnqpCache OsuRegistrationStatus and AutoConnectAllowedOEM.".into(),
            applied: hotspot20_off,
            requires_admin: true,
        },
        NetworkTweakInfo {
            id: "netbios-p2p".into(),
            title: "Restrict NetBIOS Broadcast (P-Node)".into(),
            description: "Sets NetBT NodeType=2 to avoid broadcast NetBIOS name resolution.".into(),
            applied: netbios_p2p,
            requires_admin: true,
        },
    ]
}

#[cfg(windows)]
pub fn get_network_tools_snapshot(is_admin: bool) -> NetworkToolsSnapshot {
    let (adapters, tweaks) = std::thread::scope(|s| {
        let h_adapters = s.spawn(collect_adapters);
        let h_tweaks = s.spawn(collect_network_tweaks);
        (
            h_adapters.join().unwrap_or_default(),
            h_tweaks.join().unwrap_or_default(),
        )
    });
    NetworkToolsSnapshot {
        adapters,
        tweaks,
        is_admin,
    }
}

#[cfg(not(windows))]
pub fn get_network_tools_snapshot(is_admin: bool) -> NetworkToolsSnapshot {
    NetworkToolsSnapshot {
        adapters: Vec::new(),
        tweaks: Vec::new(),
        is_admin,
    }
}

#[cfg(windows)]
pub fn set_adapter_dns(adapter_name: &str, ipv4: Vec<String>, ipv6: Vec<String>) -> Result<String, String> {
    let nic = validate_adapter_name(adapter_name)?;
    let v4 = validate_ipv4_list(&ipv4)?;
    let v6 = validate_ipv6_list(&ipv6)?;
    if v4.is_empty() && v6.is_empty() {
        return Err("Provide at least one valid DNS address".to_string());
    }

    if let Some(primary) = v4.first() {
        let (code, out) = run_hidden_cmd(
            "netsh.exe",
            &["interface", "ip", "set", "dns", &nic, "static", primary],
        )?;
        if code != 0 {
            return Err(format!("Failed to set primary IPv4 DNS: {out}"));
        }
        if let Some(secondary) = v4.get(1) {
            let _ = run_hidden_cmd(
                "netsh.exe",
                &["interface", "ip", "add", "dns", &nic, secondary, "index=2"],
            );
        }
    }

    if let Some(primary6) = v6.first() {
        let (code, out) = run_hidden_cmd(
            "netsh.exe",
            &["interface", "ipv6", "set", "dnsservers", &nic, "static", primary6, "primary"],
        )?;
        if code != 0 {
            return Err(format!("Failed to set primary IPv6 DNS: {out}"));
        }
        if let Some(secondary6) = v6.get(1) {
            let _ = run_hidden_cmd(
                "netsh.exe",
                &["interface", "ipv6", "add", "dnsservers", &nic, secondary6, "index=2"],
            );
        }
    }

    Ok(format!("Updated DNS for '{nic}'"))
}

#[cfg(not(windows))]
pub fn set_adapter_dns(_adapter_name: &str, _ipv4: Vec<String>, _ipv6: Vec<String>) -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn reset_adapter_dns(adapter_name: &str) -> Result<String, String> {
    let nic = validate_adapter_name(adapter_name)?;
    let (code, out) = run_hidden_cmd("netsh.exe", &["interface", "ip", "set", "dns", &nic, "dhcp"])?;
    if code != 0 {
        return Err(format!("Failed to reset IPv4 DNS: {out}"));
    }
    let _ = run_hidden_cmd("netsh.exe", &["interface", "ipv6", "set", "dnsservers", &nic, "dhcp"]);
    Ok(format!("Reset DNS to DHCP for '{nic}'"))
}

#[cfg(not(windows))]
pub fn reset_adapter_dns(_adapter_name: &str) -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn run_network_action(action: &str) -> Result<String, String> {
    match action {
        "flush_dns" => {
            let (code, out) = run_hidden_cmd("ipconfig.exe", &["/flushdns"])?;
            if code == 0 {
                Ok("DNS resolver cache flushed.".to_string())
            } else {
                Err(format!("ipconfig /flushdns failed: {out}"))
            }
        }
        "release_renew" => {
            let _ = run_hidden_cmd("ipconfig.exe", &["/release"]);
            let (code, out) = run_hidden_cmd("ipconfig.exe", &["/renew"])?;
            if code == 0 {
                Ok("IP lease released and renewed.".to_string())
            } else {
                Err(format!("ipconfig /renew failed: {out}"))
            }
        }
        "reset_tcpip" => {
            let (code, out) = run_hidden_cmd("netsh.exe", &["int", "ip", "reset"])?;
            if code == 0 {
                Ok("TCP/IP stack reset. Reboot recommended to complete.".to_string())
            } else {
                Err(format!("netsh int ip reset failed: {out}"))
            }
        }
        _ => Err(format!("Unknown network action: {action}")),
    }
}

#[cfg(not(windows))]
pub fn run_network_action(_action: &str) -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn toggle_network_tweak(tweak_id: &str, enable: bool) -> Result<String, String> {
    match tweak_id {
        "network-throttling" => {
            let subkey = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";
            if enable {
                write_dword(HKEY_LOCAL_MACHINE, subkey, "NetworkThrottlingIndex", 0xFFFF_FFFF)?;
            } else {
                write_dword(HKEY_LOCAL_MACHINE, subkey, "NetworkThrottlingIndex", 10)?;
            }
            Ok(format!("Network throttling {}", if enable { "disabled" } else { "restored" }))
        }
        "p2p-delivery" => {
            let subkey = r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization";
            if enable {
                write_dword(HKEY_LOCAL_MACHINE, subkey, "DODownloadMode", 0)?;
            } else {
                delete_value(HKEY_LOCAL_MACHINE, subkey, "DODownloadMode")?;
            }
            Ok(format!("Windows Update P2P {}", if enable { "disabled" } else { "restored" }))
        }
        "rss" => {
            let arg = if enable { "rss=enabled" } else { "rss=disabled" };
            let (code, out) = run_hidden_cmd("netsh.exe", &["int", "tcp", "set", "global", arg])?;
            if code != 0 {
                return Err(format!("netsh failed: {out}"));
            }
            Ok(format!("RSS {}", if enable { "enabled" } else { "disabled" }))
        }
        "ecn" => {
            let arg = if enable { "ecncapability=enabled" } else { "ecncapability=disabled" };
            let (code, out) = run_hidden_cmd("netsh.exe", &["int", "tcp", "set", "global", arg])?;
            if code != 0 {
                return Err(format!("netsh failed: {out}"));
            }
            Ok(format!("ECN {}", if enable { "enabled" } else { "disabled" }))
        }
        "netbios-p2p" => {
            let subkey = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters";
            if enable {
                write_dword(HKEY_LOCAL_MACHINE, subkey, "NodeType", 2)?;
            } else {
                delete_value(HKEY_LOCAL_MACHINE, subkey, "NodeType")?;
            }
            Ok(format!("NetBIOS P-Node {}", if enable { "enabled" } else { "restored" }))
        }
        "nagle" => {
            let base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
            if let Some(k) = open_key(HKEY_LOCAL_MACHINE, base) {
                for sub in enum_subkeys(k.0) {
                    let path = format!(r"{base}\{sub}");
                    if enable {
                        let _ = write_dword(HKEY_LOCAL_MACHINE, &path, "TcpAckFrequency", 1);
                        let _ = write_dword(HKEY_LOCAL_MACHINE, &path, "TCPNoDelay", 1);
                    } else {
                        let _ = delete_value(HKEY_LOCAL_MACHINE, &path, "TcpAckFrequency");
                        let _ = delete_value(HKEY_LOCAL_MACHINE, &path, "TCPNoDelay");
                    }
                }
            }
            Ok(format!("Nagle's algorithm {}", if enable { "disabled" } else { "restored" }))
        }
        "congestion" => {
            let provider = if enable { "congestionprovider=ctcp" } else { "congestionprovider=default" };
            for tmpl in ["template=internet", "template=internetcustom"] {
                let _ = run_hidden_cmd("netsh.exe", &["int", "tcp", "set", "supplemental", tmpl, provider]);
            }
            Ok(format!("CTCP congestion provider {}", if enable { "enabled" } else { "restored" }))
        }
        "ipv6" => {
            let subkey = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters";
            let val = if enable { 0xFF } else { 0 };
            write_dword(HKEY_LOCAL_MACHINE, subkey, "DisabledComponents", val)?;
            Ok(format!("IPv6 {}", if enable { "disabled" } else { "enabled" }))
        }
        "hotspot20" => {
            let anqp = r"SOFTWARE\Microsoft\WlanSvc\AnqpCache";
            let wcm = r"SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config";
            if enable {
                write_dword(HKEY_LOCAL_MACHINE, anqp, "OsuRegistrationStatus", 0)?;
                write_dword(HKEY_LOCAL_MACHINE, wcm, "AutoConnectAllowedOEM", 0)?;
            } else {
                delete_value(HKEY_LOCAL_MACHINE, anqp, "OsuRegistrationStatus")?;
                delete_value(HKEY_LOCAL_MACHINE, wcm, "AutoConnectAllowedOEM")?;
            }
            Ok(format!("Hotspot 2.0 {}", if enable { "disabled" } else { "restored" }))
        }
        _ => Err(format!("Unknown network tweak: {tweak_id}")),
    }
}

#[cfg(windows)]
pub fn open_network_settings(target: &str) -> Result<(), String> {
    let uri = match target {
        "settings" => "ms-settings:network",
        "adapters" => "ncpa.cpl",
        _ => return Err(format!("Unsupported network settings target: {target}")),
    };
    crate::collectors::hidden_command("cmd.exe")
        .args(["/c", "start", "", uri])
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(not(windows))]
pub fn open_network_settings(_target: &str) -> Result<(), String> {
    Err("Windows only".to_string())
}

#[cfg(not(windows))]
pub fn toggle_network_tweak(_tweak_id: &str, _enable: bool) -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_adapter_and_ip_addresses() {
        assert!(validate_adapter_name("Wi-Fi").is_ok());
        assert!(validate_adapter_name("Ethernet & calc").is_err());
        assert!(validate_ipv4_list(&["1.1.1.1".into(), "1.0.0.1".into()]).is_ok());
        assert!(validate_ipv4_list(&["999.1.1.1".into()]).is_err());
        assert!(validate_ipv6_list(&["2606:4700:4700::1111".into()]).is_ok());
        assert!(validate_ipv6_list(&["not-an-ip".into()]).is_err());
    }
}
