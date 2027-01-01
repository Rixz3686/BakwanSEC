use crate::models::security::{CheckStatus, DiskInfo, SecurityCheck, SystemInventory};
use chrono::Utc;
use sysinfo::{Disks, System};

#[cfg(windows)]
use crate::collectors::run_hidden_cmd;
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
fn read_hklm_string(path: &str, name: &str) -> Option<String> {
    let key = open_key(HKEY_LOCAL_MACHINE, path)?;
    read_string(key.0, name)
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
            checked_at: now.clone(),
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
            checked_at: now.clone(),
        }
    });

    // 8. Microsoft Defender SmartScreen
    let ss_policy = read_hklm_dword(r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen");
    let ss_explorer = read_hklm_string(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled");
    checks.push(match (ss_policy, ss_explorer.as_deref()) {
        (Some(0), _) | (_, Some("Off")) => SecurityCheck {
            check_id: "smartscreen".into(),
            title: "Microsoft Defender SmartScreen".into(),
            category: "Endpoint".into(),
            status: CheckStatus::Critical,
            observed_value: "Disabled".into(),
            expected_value: "Enabled (Warn/Block)".into(),
            explanation: "SmartScreen app and file reputation check is disabled.".into(),
            risk: "Unrecognized downloaded executables run without reputation warning.".into(),
            recommendation: "Enable SmartScreen in Windows Security -> App & browser control.".into(),
            checked_at: now.clone(),
        },
        (Some(1), _) | (_, Some("Warn" | "Block" | "RequireAdmin" | "On")) => SecurityCheck {
            check_id: "smartscreen".into(),
            title: "Microsoft Defender SmartScreen".into(),
            category: "Endpoint".into(),
            status: CheckStatus::Secure,
            observed_value: ss_explorer.unwrap_or_else(|| "Enabled (Policy)".into()),
            expected_value: "Enabled".into(),
            explanation: "SmartScreen checks downloaded files and apps against Microsoft reputation.".into(),
            risk: "Low risk.".into(),
            recommendation: "Keep SmartScreen enabled.".into(),
            checked_at: now.clone(),
        },
        _ => SecurityCheck {
            check_id: "smartscreen".into(),
            title: "Microsoft Defender SmartScreen".into(),
            category: "Endpoint".into(),
            status: CheckStatus::Unknown,
            observed_value: "Not readable".into(),
            expected_value: "Enabled".into(),
            explanation: "SmartScreen Registry state could not be confirmed.".into(),
            risk: "Reputation protection unverified.".into(),
            recommendation: "Check Windows Security -> App & browser control.".into(),
            checked_at: now.clone(),
        },
    });

    // 9. Defender Tamper Protection
    let tamper = read_hklm_dword(r"SOFTWARE\Microsoft\Windows Defender\Features", "TamperProtection");
    checks.push(match tamper {
        Some(5) | Some(1) => SecurityCheck {
            check_id: "tamper_protection".into(),
            title: "Defender Tamper Protection".into(),
            category: "Endpoint".into(),
            status: CheckStatus::Secure,
            observed_value: format!("Enabled (TamperProtection={})", tamper.unwrap_or(5)),
            expected_value: "Enabled".into(),
            explanation: "Prevents unauthorized apps from changing Defender security settings.".into(),
            risk: "Low risk.".into(),
            recommendation: "Keep Tamper Protection enabled.".into(),
            checked_at: now.clone(),
        },
        Some(v) => SecurityCheck {
            check_id: "tamper_protection".into(),
            title: "Defender Tamper Protection".into(),
            category: "Endpoint".into(),
            status: CheckStatus::Warning,
            observed_value: format!("Disabled or managed (TamperProtection={v})"),
            expected_value: "Enabled".into(),
            explanation: "Tamper Protection is not active.".into(),
            risk: "Local admin scripts or malware could disable Defender settings.".into(),
            recommendation: "Enable Tamper Protection in Windows Security.".into(),
            checked_at: now.clone(),
        },
        None => SecurityCheck {
            check_id: "tamper_protection".into(),
            title: "Defender Tamper Protection".into(),
            category: "Endpoint".into(),
            status: CheckStatus::Unknown,
            observed_value: "Restricted / Not readable".into(),
            expected_value: "Enabled".into(),
            explanation: "TamperProtection key is protected or unavailable.".into(),
            risk: "Verify Tamper Protection in Windows Security.".into(),
            recommendation: "Open Windows Security -> Virus & threat protection settings.".into(),
            checked_at: now.clone(),
        },
    });

    // 10. Controlled Folder Access
    let cfa = read_hklm_dword(
        r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
        "EnableControlledFolderAccess",
    );
    checks.push(match cfa {
        Some(1) => SecurityCheck {
            check_id: "controlled_folder_access".into(),
            title: "Controlled Folder Access".into(),
            category: "Endpoint".into(),
            status: CheckStatus::Secure,
            observed_value: "Enabled".into(),
            expected_value: "Enabled".into(),
            explanation: "Ransomware protection blocks untrusted apps from modifying protected folders.".into(),
            risk: "Low risk.".into(),
            recommendation: "Keep Controlled Folder Access enabled.".into(),
            checked_at: now.clone(),
        },
        Some(0) | None => SecurityCheck {
            check_id: "controlled_folder_access".into(),
            title: "Controlled Folder Access".into(),
            category: "Endpoint".into(),
            status: CheckStatus::Warning,
            observed_value: "Disabled (default)".into(),
            expected_value: "Enabled".into(),
            explanation: "Controlled Folder Access is not turned on.".into(),
            risk: "Protected user folders rely only on standard file permissions.".into(),
            recommendation: "Enable Controlled Folder Access in Windows Security -> Ransomware protection.".into(),
            checked_at: now.clone(),
        },
        Some(v) => SecurityCheck {
            check_id: "controlled_folder_access".into(),
            title: "Controlled Folder Access".into(),
            category: "Endpoint".into(),
            status: CheckStatus::Warning,
            observed_value: format!("Audit / custom mode ({v})"),
            expected_value: "Enabled (1)".into(),
            explanation: "Controlled Folder Access is in non-blocking mode.".into(),
            risk: "Writes are audited rather than blocked.".into(),
            recommendation: "Switch to Enabled (1) when ready.".into(),
            checked_at: now.clone(),
        },
    });

    // 11. BitLocker (System Drive C:)
    let bitlocker_out = run_hidden_cmd("manage-bde.exe", &["-status", "C:"]);
    checks.push(match bitlocker_out {
        Ok((0, ref text)) if text.contains("Protection On") => SecurityCheck {
            check_id: "bitlocker".into(),
            title: "BitLocker Drive Encryption (C:)".into(),
            category: "Encryption".into(),
            status: CheckStatus::Secure,
            observed_value: "Protection On".into(),
            expected_value: "Protection On".into(),
            explanation: "System volume C: is encrypted and protected by BitLocker.".into(),
            risk: "Low risk.".into(),
            recommendation: "Keep BitLocker recovery key backed up.".into(),
            checked_at: now.clone(),
        },
        Ok((0, ref text)) if text.contains("Protection Off") => SecurityCheck {
            check_id: "bitlocker".into(),
            title: "BitLocker Drive Encryption (C:)".into(),
            category: "Encryption".into(),
            status: CheckStatus::Warning,
            observed_value: "Protection Off".into(),
            expected_value: "Protection On".into(),
            explanation: "System volume C: is not protected by BitLocker.".into(),
            risk: "Offline disk access could read unencrypted data if device is lost.".into(),
            recommendation: "Enable BitLocker or Device Encryption in Settings.".into(),
            checked_at: now.clone(),
        },
        _ => SecurityCheck {
            check_id: "bitlocker".into(),
            title: "BitLocker Drive Encryption (C:)".into(),
            category: "Encryption".into(),
            status: CheckStatus::Unknown,
            observed_value: "Requires elevation or unsupported edition".into(),
            expected_value: "Protection On".into(),
            explanation: "manage-bde requires Administrator privileges or BitLocker support.".into(),
            risk: "Disk encryption status unconfirmed.".into(),
            recommendation: "Run BakwanSEC as Administrator to verify BitLocker.".into(),
            checked_at: now.clone(),
        },
    });

    // 12. Windows Update Service
    let wu_start = read_hklm_dword(r"SYSTEM\CurrentControlSet\Services\wuauserv", "Start");
    checks.push(match wu_start {
        Some(2) | Some(3) => SecurityCheck {
            check_id: "windows_update_service".into(),
            title: "Windows Update Service".into(),
            category: "Patching".into(),
            status: CheckStatus::Secure,
            observed_value: if wu_start == Some(2) { "Automatic".into() } else { "Manual (Trigger)".into() },
            expected_value: "Automatic or Manual".into(),
            explanation: "Windows Update service (wuauserv) is enabled to receive security patches.".into(),
            risk: "Low risk.".into(),
            recommendation: "Keep Windows Update enabled.".into(),
            checked_at: now.clone(),
        },
        Some(4) => SecurityCheck {
            check_id: "windows_update_service".into(),
            title: "Windows Update Service".into(),
            category: "Patching".into(),
            status: CheckStatus::Critical,
            observed_value: "Disabled (Start=4)".into(),
            expected_value: "Manual or Automatic".into(),
            explanation: "Windows Update service is disabled.".into(),
            risk: "System will not receive critical OS and Defender security updates.".into(),
            recommendation: "Set wuauserv startup type back to Manual or Automatic.".into(),
            checked_at: now.clone(),
        },
        _ => SecurityCheck {
            check_id: "windows_update_service".into(),
            title: "Windows Update Service".into(),
            category: "Patching".into(),
            status: CheckStatus::Unknown,
            observed_value: "Not readable".into(),
            expected_value: "Manual or Automatic".into(),
            explanation: "Could not read wuauserv service configuration.".into(),
            risk: "Patching capability unverified.".into(),
            recommendation: "Check Services -> Windows Update.".into(),
            checked_at: now.clone(),
        },
    });

    // 11. Windows Firewall (Domain, Standard, Public profiles)
    let fw_profiles = [
        ("Domain", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile"),
        ("Private", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile"),
        ("Public", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile"),
    ];
    let fw_states: Vec<(&str, Option<u32>)> = fw_profiles
        .iter()
        .map(|(label, path)| (*label, read_hklm_dword(path, "EnableFirewall")))
        .collect();
    let fw_all_on = fw_states.iter().all(|(_, v)| *v == Some(1));
    let fw_any_off = fw_states.iter().any(|(_, v)| *v == Some(0));
    let fw_summary = fw_states
        .iter()
        .map(|(l, v)| format!("{l}: {}", match v { Some(1) => "On", Some(0) => "Off", _ => "?" }))
        .collect::<Vec<_>>()
        .join(", ");

    checks.push(SecurityCheck {
        check_id: "windows_firewall".into(),
        title: "Windows Defender Firewall".into(),
        category: "Network Security".into(),
        status: if fw_all_on {
            CheckStatus::Secure
        } else if fw_any_off {
            CheckStatus::Critical
        } else {
            CheckStatus::Unknown
        },
        observed_value: fw_summary,
        expected_value: "Domain: On, Private: On, Public: On".into(),
        explanation: "Checks EnableFirewall across Domain, Private, and Public profiles.".into(),
        risk: "Disabled firewall profiles expose listening ports to network traffic.".into(),
        recommendation: "Enable Windows Defender Firewall for all network profiles.".into(),
        checked_at: now.clone(),
    });

    // 12. Windows Defender Service (WinDefend)
    let windefend_start = read_hklm_dword(r"SYSTEM\CurrentControlSet\Services\WinDefend", "Start");
    let windefend_running = run_hidden_cmd("sc.exe", &["query", "WinDefend"])
        .map(|(_, s)| s.contains("RUNNING"))
        .unwrap_or(false);
    checks.push(SecurityCheck {
        check_id: "defender_service".into(),
        title: "Windows Defender Service".into(),
        category: "Endpoint Protection".into(),
        status: if windefend_running {
            CheckStatus::Secure
        } else if windefend_start == Some(4) {
            CheckStatus::Critical
        } else {
            CheckStatus::Warning
        },
        observed_value: if windefend_running {
            "Running".into()
        } else {
            format!("Not running (Start={})", windefend_start.map(|v| v.to_string()).unwrap_or_else(|| "?".into()))
        },
        expected_value: "Running (Automatic)".into(),
        explanation: "Checks whether the core WinDefend antivirus service is running.".into(),
        risk: "Inactive WinDefend service leaves Windows Defender offline.".into(),
        recommendation: "Ensure WinDefend is running or another AV is registered.".into(),
        checked_at: now,
    });

    checks
}

#[cfg(windows)]
fn find_mpcmdrun() -> Option<String> {
    let default = r"C:\Program Files\Windows Defender\MpCmdRun.exe";
    if std::path::Path::new(default).exists() {
        return Some(default.to_string());
    }
    None
}

#[cfg(windows)]
pub fn run_defender_quick_scan() -> Result<String, String> {
    let exe = find_mpcmdrun().ok_or_else(|| "MpCmdRun.exe not found".to_string())?;
    let (code, out) = run_hidden_cmd(&exe, &["-Scan", "-ScanType", "1"])?;
    if code == 0 {
        Ok("Defender Quick Scan completed with no threats found.".to_string())
    } else {
        Err(format!("Defender Quick Scan exited with {code}: {out}"))
    }
}

#[cfg(not(windows))]
pub fn run_defender_quick_scan() -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn update_defender_signatures() -> Result<String, String> {
    let exe = find_mpcmdrun().ok_or_else(|| "MpCmdRun.exe not found".to_string())?;
    let (code, out) = run_hidden_cmd(&exe, &["-SignatureUpdate"])?;
    if code == 0 {
        Ok("Defender signatures updated.".to_string())
    } else {
        Err(format!("Signature update exited with {code}: {out}"))
    }
}

#[cfg(not(windows))]
pub fn update_defender_signatures() -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn open_windows_security() -> Result<(), String> {
    open_security_uri("home")
}

#[cfg(not(windows))]
pub fn open_windows_security() -> Result<(), String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn open_security_uri(uri_key: &str) -> Result<(), String> {
    let uri = match uri_key {
        "home" => "windowsdefender://",
        "threatsettings" => "windowsdefender://threatsettings/",
        "network" => "windowsdefender://network/",
        "windowsupdate" => "ms-settings:windowsupdate",
        "smartscreen" => "windowsdefender://smartscreenpua/",
        "uac" => "ms-settings:useraccounts",
        "ransomware" => "windowsdefender://ransomwareprotection/",
        "bitlocker" => "ms-settings:deviceencryption",
        _ => return Err(format!("Unsupported security URI key: {uri_key}")),
    };
    crate::collectors::hidden_command("cmd.exe")
        .args(["/C", "start", "", uri])
        .spawn()
        .map_err(|e| format!("Failed to open security page: {e}"))?;
    Ok(())
}

#[cfg(not(windows))]
pub fn open_security_uri(_uri_key: &str) -> Result<(), String> {
    Err("Windows only".to_string())
}

#[cfg(not(windows))]
pub fn collect_security_posture() -> Vec<SecurityCheck> {
    Vec::new()
}
