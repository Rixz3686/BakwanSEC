use crate::models::security::{CheckStatus, DiskInfo, SecurityCheck, SystemInventory};
use chrono::Utc;
use sysinfo::{Disks, System};

#[cfg(windows)]
use crate::collectors::winreg_util::{open_key, read_dword, read_string};
#[cfg(windows)]
use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

pub fn collect_system_inventory() -> SystemInventory {
    let mut sys = System::new();
    sys.refresh_cpu_list(sysinfo::CpuRefreshKind::everything());
    sys.refresh_memory();

    let disks = Disks::new_with_refreshed_list()
        .iter()
        .map(|d| DiskInfo {
            name: d.name().to_string_lossy().into_owned(),
            mount_point: d.mount_point().to_string_lossy().into_owned(),
            total_gb: d.total_space() / (1024 * 1024 * 1024),
            available_gb: d.available_space() / (1024 * 1024 * 1024),
            file_system: d.file_system().to_string_lossy().into_owned(),
        })
        .collect();

    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .unwrap_or_else(|| "Unknown CPU".to_string());

    #[cfg(windows)]
    let os_build = open_key(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
    )
    .and_then(|k| {
        let build = read_string(k.0, "CurrentBuildNumber")?;
        let ubr = read_dword(k.0, "UBR").unwrap_or(0);
        Some(format!("{build}.{ubr}"))
    })
    .unwrap_or_else(|| System::os_version().unwrap_or_else(|| "Unknown".to_string()));

    #[cfg(not(windows))]
    let os_build = System::os_version().unwrap_or_else(|| "Unknown".to_string());

    SystemInventory {
        hostname: System::host_name().unwrap_or_else(|| "Unknown".to_string()),
        os_name: System::name().unwrap_or_else(|| "Windows".to_string()),
        os_version: System::long_os_version().unwrap_or_else(|| "Windows".to_string()),
        os_build,
        architecture: std::env::consts::ARCH.to_string(),
        uptime_seconds: System::uptime(),
        cpu_brand,
        cpu_cores: sys.cpus().len(),
        total_memory_mb: sys.total_memory() / (1024 * 1024),
        used_memory_mb: sys.used_memory() / (1024 * 1024),
        disks,
    }
}

#[cfg(windows)]
fn read_hklm_dword(path: &str, name: &str) -> Option<u32> {
    let key = open_key(HKEY_LOCAL_MACHINE, path)?;
    read_dword(key.0, name)
}

#[cfg(windows)]
pub fn collect_security_posture() -> Vec<SecurityCheck> {
    let now = Utc::now().to_rfc3339();
    let mut checks = Vec::new();

    // 1. UAC EnableLUA
    let uac_val = read_hklm_dword(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
    );
    checks.push(match uac_val {
        Some(1) => SecurityCheck {
            check_id: "uac_enabled".into(),
            title: "User Account Control (UAC)".into(),
            category: "Privilege".into(),
            status: CheckStatus::Secure,
            observed_value: "Enabled (EnableLUA=1)".into(),
            expected_value: "Enabled (EnableLUA=1)".into(),
            explanation: "UAC prompts for elevation before administrative changes occur.".into(),
            risk: "Low risk when enabled.".into(),
            recommendation: "Keep UAC enabled.".into(),
            checked_at: now.clone(),
        },
        Some(v) => SecurityCheck {
            check_id: "uac_enabled".into(),
            title: "User Account Control (UAC)".into(),
            category: "Privilege".into(),
            status: CheckStatus::Critical,
            observed_value: format!("Disabled (EnableLUA={v})"),
            expected_value: "Enabled (EnableLUA=1)".into(),
            explanation: "UAC is disabled in Registry policy.".into(),
            risk: "Processes can elevate or modify system state without consent prompts.".into(),
            recommendation: "Set EnableLUA=1 in Windows Security or Group Policy.".into(),
            checked_at: now.clone(),
        },
        None => SecurityCheck {
            check_id: "uac_enabled".into(),
            title: "User Account Control (UAC)".into(),
            category: "Privilege".into(),
            status: CheckStatus::Unknown,
            observed_value: "Not readable".into(),
            expected_value: "Enabled (EnableLUA=1)".into(),
            explanation: "Could not read UAC policy key.".into(),
            risk: "Unable to verify elevation protection.".into(),
            recommendation: "Run as Administrator or inspect UAC settings manually.".into(),
            checked_at: now.clone(),
        },
    });

    // 2. Windows Firewall Profiles (Domain, Private, Public)
    for (id, label, subkey) in [
        ("fw_domain", "Firewall (Domain Profile)", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile"),
        ("fw_private", "Firewall (Private Profile)", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile"),
        ("fw_public", "Firewall (Public Profile)", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile"),
    ] {
        let val = read_hklm_dword(subkey, "EnableFirewall");
        checks.push(match val {
            Some(1) => SecurityCheck {
                check_id: id.into(),
                title: label.into(),
                category: "Network".into(),
                status: CheckStatus::Secure,
                observed_value: "Enabled".into(),
                expected_value: "Enabled".into(),
                explanation: "Inbound/outbound filtering is active for this profile.".into(),
                risk: "Low risk.".into(),
                recommendation: "Keep Windows Firewall enabled.".into(),
                checked_at: now.clone(),
            },
            Some(0) => SecurityCheck {
                check_id: id.into(),
                title: label.into(),
                category: "Network".into(),
                status: CheckStatus::Critical,
                observed_value: "Disabled".into(),
                expected_value: "Enabled".into(),
                explanation: "Windows Firewall is turned off for this network profile.".into(),
                risk: "Local services are exposed to inbound network traffic.".into(),
                recommendation: "Enable Windows Defender Firewall for this profile.".into(),
                checked_at: now.clone(),
            },
            _ => SecurityCheck {
                check_id: id.into(),
                title: label.into(),
                category: "Network".into(),
                status: CheckStatus::Unknown,
                observed_value: "Not readable".into(),
                expected_value: "Enabled".into(),
                explanation: "Unable to read FirewallPolicy Registry value.".into(),
                risk: "Firewall state cannot be confirmed.".into(),
                recommendation: "Check Windows Security -> Firewall & network protection.".into(),
                checked_at: now.clone(),
            },
        });
    }

    // 3. Microsoft Defender Real-Time Protection
    let rtp_disabled = read_hklm_dword(
        r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
        "DisableRealtimeMonitoring",
    );
    let defender_service = read_hklm_dword(r"SYSTEM\CurrentControlSet\Services\WinDefend", "Start");
    checks.push(match (rtp_disabled, defender_service) {
        (Some(1), _) => SecurityCheck {
            check_id: "defender_rtp".into(),
            title: "Microsoft Defender Real-Time Protection".into(),
            category: "Endpoint".into(),
            status: CheckStatus::Critical,
            observed_value: "Disabled via policy".into(),
            expected_value: "Enabled".into(),
            explanation: "DisableRealtimeMonitoring is set to 1.".into(),
            risk: "Malicious binaries are not scanned on execution.".into(),
            recommendation: "Re-enable Real-Time Protection in Windows Security.".into(),
            checked_at: now.clone(),
        },
        (_, Some(2)) => SecurityCheck {
            check_id: "defender_rtp".into(),
            title: "Microsoft Defender Real-Time Protection".into(),
            category: "Endpoint".into(),
            status: CheckStatus::Secure,
            observed_value: "WinDefend Automatic & RTP not disabled".into(),
            expected_value: "Enabled".into(),
            explanation: "Defender service is set to Automatic start and RTP is not disabled by policy.".into(),
            risk: "Low risk.".into(),
            recommendation: "Keep Microsoft Defender active and updated.".into(),
            checked_at: now.clone(),
        },
        _ => SecurityCheck {
            check_id: "defender_rtp".into(),
            title: "Microsoft Defender Real-Time Protection".into(),
            category: "Endpoint".into(),
            status: CheckStatus::Unknown,
            observed_value: "Protected or third-party AV".into(),
            expected_value: "Enabled".into(),
            explanation: "Defender Registry keys are restricted or managed by another provider.".into(),
            risk: "Verify active antivirus protection in Windows Security.".into(),
            recommendation: "Open Windows Security -> Virus & threat protection.".into(),
            checked_at: now.clone(),
        },
    });

    // 4. Secure Boot
    let sb = read_hklm_dword(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled");
    checks.push(match sb {
        Some(1) => SecurityCheck {
            check_id: "secure_boot".into(),
            title: "UEFI Secure Boot".into(),
            category: "Boot".into(),
            status: CheckStatus::Secure,
            observed_value: "Enabled".into(),
            expected_value: "Enabled".into(),
            explanation: "UEFI firmware verifies boot signatures.".into(),
            risk: "Low risk.".into(),
            recommendation: "Keep Secure Boot enabled.".into(),
            checked_at: now.clone(),
        },
        Some(0) => SecurityCheck {
            check_id: "secure_boot".into(),
            title: "UEFI Secure Boot".into(),
            category: "Boot".into(),
            status: CheckStatus::Warning,
            observed_value: "Disabled".into(),
            expected_value: "Enabled".into(),
            explanation: "UEFISecureBootEnabled is 0.".into(),
            risk: "Unsigned bootloaders or rootkits face fewer pre-OS checks.".into(),
            recommendation: "Enable Secure Boot in UEFI firmware settings.".into(),
            checked_at: now.clone(),
        },
        _ => SecurityCheck {
            check_id: "secure_boot".into(),
            title: "UEFI Secure Boot".into(),
            category: "Boot".into(),
            status: CheckStatus::Unknown,
            observed_value: "Unavailable".into(),
            expected_value: "Enabled".into(),
            explanation: "SecureBoot state key is unavailable (Legacy BIOS or restricted).".into(),
            risk: "Boot integrity cannot be verified.".into(),
            recommendation: "Run msinfo32 to inspect Secure Boot State.".into(),
            checked_at: now.clone(),
        },
    });

    // 5. Remote Desktop (RDP)
    let rdp_denied = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
    );
    checks.push(match rdp_denied {
        Some(1) => SecurityCheck {
            check_id: "rdp_status".into(),
            title: "Remote Desktop (RDP)".into(),
            category: "Remote Access".into(),
            status: CheckStatus::Secure,
            observed_value: "Disabled".into(),
            expected_value: "Disabled (unless required)".into(),
            explanation: "Inbound Remote Desktop connections are blocked.".into(),
            risk: "Low risk.".into(),
            recommendation: "Keep RDP disabled if not needed.".into(),
            checked_at: now.clone(),
        },
        Some(0) => SecurityCheck {
            check_id: "rdp_status".into(),
            title: "Remote Desktop (RDP)".into(),
            category: "Remote Access".into(),
            status: CheckStatus::Warning,
            observed_value: "Enabled (fDenyTSConnections=0)".into(),
            expected_value: "Disabled (unless required)".into(),
            explanation: "Remote Desktop is enabled on this device.".into(),
            risk: "Increases remote brute-force surface if exposed beyond trusted LAN/VPN.".into(),
            recommendation: "Disable RDP if unused, or enforce NLA and firewall restrictions.".into(),
            checked_at: now.clone(),
        },
        _ => SecurityCheck {
            check_id: "rdp_status".into(),
            title: "Remote Desktop (RDP)".into(),
            category: "Remote Access".into(),
            status: CheckStatus::Unknown,
            observed_value: "Unknown".into(),
            expected_value: "Disabled".into(),
            explanation: "Could not read Terminal Server Registry key.".into(),
            risk: "Remote access posture unverified.".into(),
            recommendation: "Check Settings -> System -> Remote Desktop.".into(),
            checked_at: now.clone(),
        },
    });

    // 6. SMBv1 Server Protocol
    let smbv1 = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
    );
    checks.push(match smbv1 {
        Some(0) | None => SecurityCheck {
            check_id: "smbv1_disabled".into(),
            title: "SMBv1 Protocol".into(),
            category: "Network".into(),
            status: CheckStatus::Secure,
            observed_value: if smbv1 == Some(0) {
                "Explicitly Disabled (SMB1=0)".into()
            } else {
                "Not enabled (default on Windows 11)".into()
            },
            expected_value: "Disabled".into(),
            explanation: "Legacy SMBv1 protocol is disabled.".into(),
            risk: "Low risk.".into(),
            recommendation: "Keep SMBv1 disabled.".into(),
            checked_at: now.clone(),
        },
        Some(1) => SecurityCheck {
            check_id: "smbv1_disabled".into(),
            title: "SMBv1 Protocol".into(),
            category: "Network".into(),
            status: CheckStatus::Critical,
            observed_value: "Enabled (SMB1=1)".into(),
            expected_value: "Disabled".into(),
            explanation: "Legacy SMBv1 server protocol is enabled.".into(),
            risk: "SMBv1 lacks modern signing/encryption and is targeted by worm exploits.".into(),
            recommendation: "Disable SMBv1 in Windows Features.".into(),
            checked_at: now.clone(),
        },
        Some(v) => SecurityCheck {
            check_id: "smbv1_disabled".into(),
            title: "SMBv1 Protocol".into(),
            category: "Network".into(),
            status: CheckStatus::Warning,
            observed_value: format!("Unexpected value SMB1={v}"),
            expected_value: "Disabled".into(),
            explanation: "Non-standard SMB1 Registry value detected.".into(),
            risk: "Legacy SMB behavior may be active.".into(),
            recommendation: "Verify SMBv1 feature state.".into(),
            checked_at: now.clone(),
        },
    });

    // 7. Pending Reboot
    let pending_wu = open_key(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    )
    .is_some();
    let pending_cbs = open_key(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    )
    .is_some();
    checks.push(if pending_wu || pending_cbs {
        SecurityCheck {
            check_id: "pending_reboot".into(),
            title: "Windows Update Reboot Status".into(),
            category: "Patching".into(),
            status: CheckStatus::Warning,
            observed_value: "Reboot required".into(),
            expected_value: "No pending reboot".into(),
            explanation: "Pending Windows Update or servicing reboot marker detected.".into(),
            risk: "Security patches may not take effect until restart.".into(),
            recommendation: "Restart Windows to finalize pending updates.".into(),
            checked_at: now,
        }
    } else {
        SecurityCheck {
            check_id: "pending_reboot".into(),
            title: "Windows Update Reboot Status".into(),
            category: "Patching".into(),
            status: CheckStatus::Secure,
            observed_value: "No pending reboot".into(),
            expected_value: "No pending reboot".into(),
            explanation: "No pending servicing or Windows Update reboot flags found.".into(),
            risk: "Low risk.".into(),
            recommendation: "Keep Windows Update automatic.".into(),
            checked_at: now,
        }
    });

    checks
}

#[cfg(not(windows))]
pub fn collect_security_posture() -> Vec<SecurityCheck> {
    Vec::new()
}
