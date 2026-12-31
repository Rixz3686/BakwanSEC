use crate::collectors::run_hidden_cmd as run_cmd;
use crate::collectors::winreg_util::{
    delete_value, enum_subkeys, open_key, read_dword, read_string, write_dword,
};
use chrono::Utc;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
use windows::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

const SAFE_APPX: &[&str] = &[
    "Microsoft.OutlookForWindows",
    "Microsoft.ZuneMusic",
    "Clipchamp.Clipchamp",
    "Microsoft.BingNews",
    "Microsoft.BingWeather",
    "Microsoft.MicrosoftSolitaireCollection",
    "Microsoft.WindowsFeedbackHub",
    "Microsoft.Getstarted",
    "Microsoft.People",
];

const XBOX_APPX: &[&str] = &[
    "Microsoft.XboxGamingOverlay",
    "Microsoft.XboxSpeechToTextOverlay",
    "Microsoft.Xbox.TCUI",
    "Microsoft.XboxIdentityProvider",
];

const XBOX_ALL_USERS_APPX: &[&str] = &["Microsoft.GamingServices"];

const XBOX_SERVICES: &[&str] = &[
    "XboxService",
    "XblAuthManager",
    "XblGameSave",
    "XboxGipSvc",
    "XboxNetApiSvc",
];

const TELEMETRY_SERVICES: &[&str] = &["DiagTrack", "dmwappushservice", "MapsBroker", "RetailDemo"];

const TELEMETRY_TASKS: &[&str] = &[
    r"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
    r"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip",
    r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
];

const RESERVE_PATH: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\ReserveManager";
const RESERVE_VALUES: &[&str] = &[
    "ShippedWithReserves",
    "PassedPolicy",
    "ActiveScenario",
    "TiAttemptedInitialization",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebloatTweakInfo {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub risk: String,
    pub requires_admin: bool,
    pub applied: bool,
    pub current_state: String,
    pub reversible: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebloatPreset {
    pub id: String,
    pub name: String,
    pub description: String,
    pub tweak_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebloatBackupSummary {
    pub filename: String,
    pub created_at: String,
    pub entry_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebloatSnapshot {
    pub is_admin: bool,
    pub process_count: usize,
    pub running_services: usize,
    pub total_ram_gb: f64,
    pub svchost_current_kb: u32,
    pub svchost_target_kb: u32,
    pub tweaks: Vec<DebloatTweakInfo>,
    pub presets: Vec<DebloatPreset>,
    pub backups: Vec<DebloatBackupSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebloatRunResult {
    pub dry_run: bool,
    pub applied_count: usize,
    pub skipped_count: usize,
    pub warning_count: usize,
    pub backup_file: Option<String>,
    pub logs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RegBackupEntry {
    hive: String,
    subkey: String,
    name: String,
    existed: bool,
    previous_value: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ServiceBackupEntry {
    name: String,
    previous_start: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TaskBackupEntry {
    task_path: String,
    was_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DebloatBackupFile {
    created_at: String,
    registry: Vec<RegBackupEntry>,
    services: Vec<ServiceBackupEntry>,
    tasks: Vec<TaskBackupEntry>,
    removed_appx: Vec<String>,
}

#[derive(Clone, Copy)]
enum RegHiveKind {
    Hkcu,
    Hklm,
}

impl RegHiveKind {
    fn as_hkey(self) -> HKEY {
        match self {
            Self::Hkcu => HKEY_CURRENT_USER,
            Self::Hklm => HKEY_LOCAL_MACHINE,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Hkcu => "HKCU",
            Self::Hklm => "HKLM",
        }
    }
}

struct RegSpec {
    hive: RegHiveKind,
    subkey: &'static str,
    name: &'static str,
    target: u32,
}

struct TweakSpec {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    description: &'static str,
    risk: &'static str,
    requires_admin: bool,
    reversible: bool,
    reg: Option<RegSpec>,
}

const TWEAK_SPECS: &[TweakSpec] = &[
    TweakSpec {
        id: "copilot",
        name: "Disable Windows Copilot",
        category: "Privacy & AI",
        description: "Sets TurnOffWindowsCopilot=1 under HKCU WindowsCopilot policy.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Policies\Microsoft\Windows\WindowsCopilot",
            name: "TurnOffWindowsCopilot",
            target: 1,
        }),
    },
    TweakSpec {
        id: "recall",
        name: "Disable Windows Recall / AI Data Analysis",
        category: "Privacy & AI",
        description: "Sets DisableAIDataAnalysis=1 under HKCU WindowsAI policy.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Policies\Microsoft\Windows\WindowsAI",
            name: "DisableAIDataAnalysis",
            target: 1,
        }),
    },
    TweakSpec {
        id: "bing-search",
        name: "Disable Bing Search Suggestions",
        category: "Privacy & AI",
        description: "Sets DisableSearchBoxSuggestions=1 under HKCU Explorer policy.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Policies\Microsoft\Windows\Explorer",
            name: "DisableSearchBoxSuggestions",
            target: 1,
        }),
    },
    TweakSpec {
        id: "widgets",
        name: "Disable Widgets / News & Interests",
        category: "Privacy & AI",
        description: "Removes MicrosoftWindows.Client.WebExperience Appx package.",
        risk: "Low",
        requires_admin: false,
        reversible: false,
        reg: None,
    },
    TweakSpec {
        id: "telemetry-reg",
        name: "Disable Telemetry (AllowTelemetry=0)",
        category: "Privacy & AI",
        description: "Sets AllowTelemetry=0 under HKLM DataCollection policy.",
        risk: "Low",
        requires_admin: true,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hklm,
            subkey: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            name: "AllowTelemetry",
            target: 0,
        }),
    },
    TweakSpec {
        id: "telemetry-tasks",
        name: "Disable Telemetry Scheduled Tasks",
        category: "Privacy & AI",
        description: "Disables Consolidator, UsbCeip, and Compatibility Appraiser scheduled tasks.",
        risk: "Low",
        requires_admin: true,
        reversible: true,
        reg: None,
    },
    TweakSpec {
        id: "wu-defer-feature",
        name: "WU Defer Feature Updates (365d)",
        category: "Windows Update",
        description: "Defers Windows Feature Updates by 365 days via WindowsUpdate policy.",
        risk: "Medium",
        requires_admin: true,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hklm,
            subkey: r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
            name: "DeferFeatureUpdatesPeriodInDays",
            target: 365,
        }),
    },
    TweakSpec {
        id: "wu-defer-quality",
        name: "WU Defer Quality Updates (4d)",
        category: "Windows Update",
        description: "Defers Windows Quality Updates by 4 days via WindowsUpdate policy.",
        risk: "Medium",
        requires_admin: true,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hklm,
            subkey: r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
            name: "DeferQualityUpdatesPeriodInDays",
            target: 4,
        }),
    },
    TweakSpec {
        id: "wu-exclude-drivers",
        name: "WU Exclude Driver Updates",
        category: "Windows Update",
        description: "Excludes driver updates from Windows Quality Updates.",
        risk: "Medium",
        requires_admin: true,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hklm,
            subkey: r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
            name: "ExcludeWUDriversInQualityUpdate",
            target: 1,
        }),
    },
    TweakSpec {
        id: "disable-gamedvr",
        name: "Disable GameDVR (AppCaptureEnabled=0)",
        category: "Gaming & Power",
        description: "Disables background GameDVR capture under HKCU GameDVR.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR",
            name: "AppCaptureEnabled",
            target: 0,
        }),
    },
    TweakSpec {
        id: "ultimate-perf",
        name: "Enable Ultimate Performance Power Plan",
        category: "Gaming & Power",
        description: "Activates or duplicates the Ultimate Performance power scheme via powercfg.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: None,
    },
    TweakSpec {
        id: "disable-hibernate",
        name: "Disable Hibernate (hiberfil.sys)",
        category: "Gaming & Power",
        description: "Runs powercfg /hibernate off to reclaim hibernation file storage.",
        risk: "Medium",
        requires_admin: true,
        reversible: true,
        reg: None,
    },
    TweakSpec {
        id: "disable-reserved-storage",
        name: "Disable Reserved Storage",
        category: "Gaming & Power",
        description: "Sets ReserveManager values to 0 and disables Reserved Storage via DISM.",
        risk: "Medium",
        requires_admin: true,
        reversible: true,
        reg: None,
    },
    TweakSpec {
        id: "safe-appx",
        name: "Remove Safe Bloatware Appx",
        category: "Bloatware & Services",
        description: "Removes OutlookForWindows, ZuneMusic, Clipchamp, BingNews, BingWeather, Solitaire, FeedbackHub, Getstarted, People.",
        risk: "Low",
        requires_admin: false,
        reversible: false,
        reg: None,
    },
    TweakSpec {
        id: "xbox-debloat",
        name: "Remove Xbox & Gaming Services",
        category: "Bloatware & Services",
        description: "Removes Xbox Appx packages, GamingServices (-AllUsers), and disables Xbox services.",
        risk: "Medium",
        requires_admin: true,
        reversible: false,
        reg: None,
    },
    TweakSpec {
        id: "telemetry-services",
        name: "Disable Telemetry & Non-Essential Services",
        category: "Bloatware & Services",
        description: "Disables DiagTrack, dmwappushservice, MapsBroker, and RetailDemo services.",
        risk: "Low",
        requires_admin: true,
        reversible: true,
        reg: None,
    },
    TweakSpec {
        id: "svchost-merge",
        name: "Merge SvcHost Processes by RAM",
        category: "Bloatware & Services",
        description: "Sets SvcHostSplitThresholdInKB to total physical RAM in KB to reduce svchost sprawl.",
        risk: "Low",
        requires_admin: true,
        reversible: true,
        reg: None,
    },
    TweakSpec {
        id: "advertising-id",
        name: "Disable Advertising ID",
        category: "Privacy & AI",
        description: "Disables Windows Advertising ID tracking under HKCU AdvertisingInfo.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
            name: "Enabled",
            target: 0,
        }),
    },
    TweakSpec {
        id: "tailored-experiences",
        name: "Disable Tailored Experiences",
        category: "Privacy & AI",
        description: "Prevents Windows from using diagnostic data for personalized tips and ads.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Privacy",
            name: "TailoredExperiencesWithDiagnosticDataEnabled",
            target: 0,
        }),
    },
    TweakSpec {
        id: "feedback-notifications",
        name: "Disable Feedback Prompts",
        category: "Privacy & AI",
        description: "Sets NumberOfSIUFInPeriod=0 under HKCU Siuf Rules.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Microsoft\Siuf\Rules",
            name: "NumberOfSIUFInPeriod",
            target: 0,
        }),
    },
    TweakSpec {
        id: "cloud-content",
        name: "Disable Cloud Optimized Content & Silent Apps",
        category: "Privacy & AI",
        description: "Stops ContentDeliveryManager from silently installing suggested Store apps.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
            name: "SilentInstalledAppsEnabled",
            target: 0,
        }),
    },
    TweakSpec {
        id: "app-launch-tracking",
        name: "Disable App Launch Tracking",
        category: "Privacy & AI",
        description: "Stops Start Menu from tracking app launch frequency.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            name: "Start_TrackProgs",
            target: 0,
        }),
    },
    TweakSpec {
        id: "timeline-history",
        name: "Disable Activity History / Timeline",
        category: "Privacy & AI",
        description: "Sets EnableActivityFeed=0 under HKLM System policy.",
        risk: "Low",
        requires_admin: true,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hklm,
            subkey: r"SOFTWARE\Policies\Microsoft\Windows\System",
            name: "EnableActivityFeed",
            target: 0,
        }),
    },
    TweakSpec {
        id: "clipboard-sync",
        name: "Disable Cloud Clipboard Sync",
        category: "Privacy & AI",
        description: "Disables cross-device clipboard history upload under HKLM System policy.",
        risk: "Low",
        requires_admin: true,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hklm,
            subkey: r"SOFTWARE\Policies\Microsoft\Windows\System",
            name: "AllowCrossDeviceClipboard",
            target: 0,
        }),
    },
    TweakSpec {
        id: "edge-telemetry",
        name: "Disable Microsoft Edge Telemetry",
        category: "Privacy & AI",
        description: "Sets DiagnosticData=0 under HKLM Edge policy.",
        risk: "Low",
        requires_admin: true,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hklm,
            subkey: r"SOFTWARE\Policies\Microsoft\Edge",
            name: "DiagnosticData",
            target: 0,
        }),
    },
    TweakSpec {
        id: "online-speech-privacy",
        name: "Disable Online Speech Recognition",
        category: "Privacy & AI",
        description: "Disables cloud speech recognition under HKCU Speech_OneCore.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy",
            name: "HasAccepted",
            target: 0,
        }),
    },
    TweakSpec {
        id: "windows-dark-mode",
        name: "Enable Windows Dark Mode (Apps)",
        category: "Windows Features",
        description: "Sets AppsUseLightTheme=0 under HKCU Themes Personalize.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            name: "AppsUseLightTheme",
            target: 0,
        }),
    },
    TweakSpec {
        id: "windows-transparency",
        name: "Disable Window Transparency Effects",
        category: "Windows Features",
        description: "Sets EnableTransparency=0 to reduce GPU/DWM compositing overhead.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            name: "EnableTransparency",
            target: 0,
        }),
    },
    TweakSpec {
        id: "verbose-logon",
        name: "Enable Verbose Boot & Logon Status",
        category: "Windows Features",
        description: "Shows detailed service/driver status messages during sign-in and shutdown.",
        risk: "Low",
        requires_admin: true,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hklm,
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            name: "VerboseStatus",
            target: 1,
        }),
    },
    TweakSpec {
        id: "error-reporting",
        name: "Disable Windows Error Reporting",
        category: "Windows Features",
        description: "Sets DoReport=0 under HKLM PCHealth ErrorReporting policy.",
        risk: "Low",
        requires_admin: true,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hklm,
            subkey: r"SOFTWARE\Policies\Microsoft\PCHealth\ErrorReporting",
            name: "DoReport",
            target: 0,
        }),
    },
    TweakSpec {
        id: "taskbar-left",
        name: "Align Taskbar to Left (Windows 11)",
        category: "Windows Features",
        description: "Sets TaskbarAl=0 under HKCU Explorer Advanced.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            name: "TaskbarAl",
            target: 0,
        }),
    },
    TweakSpec {
        id: "files-compact-mode",
        name: "Enable File Explorer Compact Mode",
        category: "Windows Features",
        description: "Sets UseCompactMode=1 to reduce row padding in File Explorer.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            name: "UseCompactMode",
            target: 1,
        }),
    },
    TweakSpec {
        id: "taskbar-end-task",
        name: "Enable Taskbar Right-Click End Task",
        category: "Windows Features",
        description: "Adds direct End Task option to Windows 11 taskbar context menu.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarDeveloperSettings",
            name: "TaskbarEndTask",
            target: 1,
        }),
    },
    TweakSpec {
        id: "snap-assist",
        name: "Disable Snap Assist Flyout",
        category: "Windows Features",
        description: "Sets SnapAssist=0 under HKCU Explorer Advanced.",
        risk: "Low",
        requires_admin: false,
        reversible: true,
        reg: Some(RegSpec {
            hive: RegHiveKind::Hkcu,
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            name: "SnapAssist",
            target: 0,
        }),
    },
];

pub fn build_presets() -> Vec<DebloatPreset> {
    vec![
        DebloatPreset {
            id: "safe".to_string(),
            name: "Preset Aman".to_string(),
            description: "Low-risk AI/privacy policies, safe Appx cleanup, telemetry services, and svchost merge.".to_string(),
            tweak_ids: vec![
                "copilot",
                "recall",
                "bing-search",
                "telemetry-reg",
                "telemetry-tasks",
                "disable-gamedvr",
                "safe-appx",
                "telemetry-services",
                "svchost-merge",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
        DebloatPreset {
            id: "storage".to_string(),
            name: "Hemat Storage".to_string(),
            description: "Preset Aman plus Widgets removal, Hibernate off, and Reserved Storage off.".to_string(),
            tweak_ids: vec![
                "copilot",
                "recall",
                "bing-search",
                "widgets",
                "telemetry-reg",
                "telemetry-tasks",
                "disable-gamedvr",
                "disable-hibernate",
                "disable-reserved-storage",
                "safe-appx",
                "telemetry-services",
                "svchost-merge",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
        DebloatPreset {
            id: "gaming".to_string(),
            name: "Gaming / Perf".to_string(),
            description: "Disables GameDVR, activates Ultimate Performance plan, cleans safe bloatware, merges svchost.".to_string(),
            tweak_ids: vec![
                "copilot",
                "recall",
                "bing-search",
                "telemetry-reg",
                "telemetry-tasks",
                "disable-gamedvr",
                "ultimate-perf",
                "safe-appx",
                "telemetry-services",
                "svchost-merge",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
        DebloatPreset {
            id: "privacy".to_string(),
            name: "Full Privacy".to_string(),
            description: "All Privacy & AI policies, telemetry tasks/services, plus Windows Update deferrals.".to_string(),
            tweak_ids: vec![
                "copilot",
                "recall",
                "bing-search",
                "widgets",
                "telemetry-reg",
                "telemetry-tasks",
                "wu-defer-feature",
                "wu-defer-quality",
                "wu-exclude-drivers",
                "telemetry-services",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
    ]
}

pub fn compute_svchost_target_kb(total_ram_bytes: u64) -> u32 {
    let kb = total_ram_bytes / 1024;
    u32::try_from(kb).unwrap_or(u32::MAX)
}

fn read_reg_dword(hive: RegHiveKind, subkey: &str, name: &str) -> Option<u32> {
    open_key(hive.as_hkey(), subkey).and_then(|k| read_dword(k.0, name))
}

fn query_installed_appx_set() -> HashSet<String> {
    let Some(root) = open_key(
        HKEY_CURRENT_USER,
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages",
    ) else {
        return HashSet::new();
    };
    enum_subkeys(root.0)
        .into_iter()
        .filter_map(|full| {
            let pkg = full.split('_').next()?.trim();
            if pkg.is_empty() {
                None
            } else {
                Some(pkg.to_ascii_lowercase())
            }
        })
        .collect()
}

fn is_service_disabled(name: &str) -> bool {
    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{name}");
    read_reg_dword(RegHiveKind::Hklm, &subkey, "Start") == Some(4)
}

fn get_service_start_mode(name: &str) -> String {
    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{name}");
    match read_reg_dword(RegHiveKind::Hklm, &subkey, "Start") {
        Some(4) => "disabled".to_string(),
        Some(2) => {
            if read_reg_dword(RegHiveKind::Hklm, &subkey, "DelayedAutostart") == Some(1) {
                "delayed-auto".to_string()
            } else {
                "auto".to_string()
            }
        }
        _ => "demand".to_string(),
    }
}

fn count_running_services() -> usize {
    run_cmd("sc", &["query", "state=", "active"])
        .map(|(_, out)| {
            out.lines()
                .filter(|l| l.trim_start().starts_with("SERVICE_NAME:"))
                .count()
        })
        .unwrap_or(0)
}

fn is_task_disabled(task_path: &str) -> bool {
    let rel = task_path.trim_start_matches('\\');
    let full = Path::new(r"C:\Windows\System32\Tasks").join(rel);
    let Ok(bytes) = fs::read(&full) else {
        return true;
    };
    let text = if bytes.starts_with(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    text.contains("<Enabled>false</Enabled>")
}

fn is_ultimate_perf_active() -> bool {
    let schemes_path = r"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes";
    let Some(root) = open_key(HKEY_LOCAL_MACHINE, schemes_path) else {
        return false;
    };
    let Some(active_guid) = read_string(root.0, "ActivePowerScheme") else {
        return false;
    };
    let clean_guid = active_guid.trim().trim_matches(|c| c == '{' || c == '}');
    if clean_guid.eq_ignore_ascii_case("e9a42b02-d5df-448d-aa00-03f14749eb61") {
        return true;
    }
    let scheme_subkey = format!(r"{schemes_path}\{active_guid}");
    open_key(HKEY_LOCAL_MACHINE, &scheme_subkey)
        .and_then(|k| read_string(k.0, "FriendlyName"))
        .is_some_and(|name| name.to_ascii_lowercase().contains("ultimate performance"))
}

fn is_hibernate_disabled() -> bool {
    !Path::new(r"C:\hiberfil.sys").exists()
}

fn evaluate_tweak_state(
    spec: &TweakSpec,
    installed_appx: &HashSet<String>,
    svchost_current_kb: u32,
    svchost_target_kb: u32,
) -> (bool, String) {
    if let Some(reg) = &spec.reg {
        let cur = read_reg_dword(reg.hive, reg.subkey, reg.name);
        let applied = cur == Some(reg.target);
        let label = match cur {
            Some(v) => format!("{}={v}", reg.name),
            None => "Not configured".to_string(),
        };
        return (applied, label);
    }

    match spec.id {
        "widgets" => {
            let present = installed_appx.contains("microsoftwindows.client.webexperience");
            (!present, if present { "Installed" } else { "Removed" }.to_string())
        }
        "telemetry-tasks" => {
            let all_disabled = TELEMETRY_TASKS.iter().all(|t| is_task_disabled(t));
            (
                all_disabled,
                if all_disabled {
                    "All 3 tasks disabled"
                } else {
                    "1+ tasks enabled"
                }
                .to_string(),
            )
        }
        "ultimate-perf" => {
            let active = is_ultimate_perf_active();
            (active, if active { "Active" } else { "Other plan" }.to_string())
        }
        "disable-hibernate" => {
            let off = is_hibernate_disabled();
            (off, if off { "Off (no hiberfil.sys)" } else { "Enabled" }.to_string())
        }
        "disable-reserved-storage" => {
            let shipped = read_reg_dword(RegHiveKind::Hklm, RESERVE_PATH, "ShippedWithReserves");
            let off = shipped == Some(0);
            (
                off,
                match shipped {
                    Some(v) => format!("ShippedWithReserves={v}"),
                    None => "Default".to_string(),
                },
            )
        }
        "safe-appx" => {
            let remaining = SAFE_APPX
                .iter()
                .filter(|p| installed_appx.contains(&p.to_ascii_lowercase()))
                .count();
            (
                remaining == 0,
                format!("{remaining}/{} installed", SAFE_APPX.len()),
            )
        }
        "xbox-debloat" => {
            let remaining = XBOX_APPX
                .iter()
                .chain(XBOX_ALL_USERS_APPX.iter())
                .filter(|p| installed_appx.contains(&p.to_ascii_lowercase()))
                .count();
            let disabled_svcs = XBOX_SERVICES.iter().filter(|s| is_service_disabled(s)).count();
            (
                remaining == 0 && disabled_svcs == XBOX_SERVICES.len(),
                format!("{remaining} Appx left, {disabled_svcs}/{} svcs disabled", XBOX_SERVICES.len()),
            )
        }
        "telemetry-services" => {
            let disabled = TELEMETRY_SERVICES
                .iter()
                .filter(|s| is_service_disabled(s))
                .count();
            (
                disabled == TELEMETRY_SERVICES.len(),
                format!("{disabled}/{} disabled", TELEMETRY_SERVICES.len()),
            )
        }
        "svchost-merge" => {
            let merged = svchost_current_kb >= svchost_target_kb && svchost_target_kb > 0;
            (
                merged,
                format!("{svchost_current_kb} KB / target {svchost_target_kb} KB"),
            )
        }
        _ => (false, "Unknown".to_string()),
    }
}

pub fn list_debloat_backups(backup_dir: &Path) -> Vec<DebloatBackupSummary> {
    let Ok(entries) = fs::read_dir(backup_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("backup_") || !name.ends_with(".json") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(parsed) = serde_json::from_str::<DebloatBackupFile>(&raw) {
                let count =
                    parsed.registry.len() + parsed.services.len() + parsed.tasks.len();
                out.push(DebloatBackupSummary {
                    filename: name,
                    created_at: parsed.created_at,
                    entry_count: count,
                });
            }
        }
    }
    out.sort_by(|a, b| b.filename.cmp(&a.filename));
    out
}

pub fn get_debloat_snapshot(backup_dir: &Path, is_admin: bool) -> DebloatSnapshot {
    let mut sys = System::new();
    sys.refresh_memory();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing(),
    );

    let total_ram_bytes = sys.total_memory();
    let total_ram_gb = (total_ram_bytes as f64) / (1024.0 * 1024.0 * 1024.0);
    let svchost_target_kb = compute_svchost_target_kb(total_ram_bytes);
    let svchost_current_kb = read_reg_dword(
        RegHiveKind::Hklm,
        r"SYSTEM\CurrentControlSet\Control",
        "SvcHostSplitThresholdInKB",
    )
    .unwrap_or(3_670_016);

    let (installed_appx, running_services, backups) = std::thread::scope(|s| {
        let h_appx = s.spawn(query_installed_appx_set);
        let h_svc = s.spawn(count_running_services);
        let h_bkp = s.spawn(|| list_debloat_backups(backup_dir));
        (
            h_appx.join().unwrap_or_default(),
            h_svc.join().unwrap_or(0),
            h_bkp.join().unwrap_or_default(),
        )
    });

    let tweaks = TWEAK_SPECS
        .par_iter()
        .map(|spec| {
            let (applied, current_state) = evaluate_tweak_state(
                spec,
                &installed_appx,
                svchost_current_kb,
                svchost_target_kb,
            );
            DebloatTweakInfo {
                id: spec.id.to_string(),
                name: spec.name.to_string(),
                category: spec.category.to_string(),
                description: spec.description.to_string(),
                risk: spec.risk.to_string(),
                requires_admin: spec.requires_admin,
                applied,
                current_state,
                reversible: spec.reversible,
            }
        })
        .collect();

    DebloatSnapshot {
        is_admin,
        process_count: sys.processes().len(),
        running_services,
        total_ram_gb: (total_ram_gb * 10.0).round() / 10.0,
        svchost_current_kb,
        svchost_target_kb,
        tweaks,
        presets: build_presets(),
        backups,
    }
}

fn record_reg_backup(backup: &mut DebloatBackupFile, hive: RegHiveKind, subkey: &str, name: &str) {
    let prev = read_reg_dword(hive, subkey, name);
    backup.registry.push(RegBackupEntry {
        hive: hive.label().to_string(),
        subkey: subkey.to_string(),
        name: name.to_string(),
        existed: prev.is_some(),
        previous_value: prev,
    });
}

fn build_batch_appx_script(pending: &[(&str, bool)]) -> String {
    let mut seen = HashSet::new();
    let mut lines = vec!["$ErrorActionPreference = 'Stop'".to_string()];
    for &(pkg, all_users) in pending {
        if !seen.insert((pkg, all_users)) {
            continue;
        }
        let escaped = pkg.replace('\'', "''");
        let block = if all_users {
            format!(
                "try {{ $p = Get-AppxPackage -AllUsers -Name '{escaped}'; if ($p) {{ $p | Remove-AppxPackage -AllUsers -ErrorAction Stop; Write-Output 'OK|{escaped}' }} else {{ Write-Output 'SKIP|{escaped}' }} }} catch {{ Write-Output ('WARN|{escaped}|' + $_.Exception.Message) }}"
            )
        } else {
            format!(
                "try {{ $p = Get-AppxPackage -Name '{escaped}'; if ($p) {{ $p | Remove-AppxPackage -ErrorAction Stop; Write-Output 'OK|{escaped}' }} else {{ Write-Output 'SKIP|{escaped}' }} }} catch {{ Write-Output ('WARN|{escaped}|' + $_.Exception.Message) }}"
            )
        };
        lines.push(block);
    }
    lines.join("; ")
}

fn flush_appx_removals(
    pending: &[(&str, bool)],
    backup: &mut DebloatBackupFile,
    logs: &mut Vec<String>,
) {
    if pending.is_empty() {
        return;
    }
    let script = build_batch_appx_script(pending);
    match run_cmd("powershell", &["-NoProfile", "-Command", &script]) {
        Ok((_code, out)) => {
            for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
                if let Some(pkg) = line.strip_prefix("OK|") {
                    backup.removed_appx.push(pkg.to_string());
                    logs.push(format!("[OK] Removed Appx: {pkg}"));
                } else if let Some(pkg) = line.strip_prefix("SKIP|") {
                    logs.push(format!("[SKIP] Appx {pkg}: not found or skipped"));
                } else if let Some(rest) = line.strip_prefix("WARN|") {
                    let (pkg, msg) = rest.split_once('|').unwrap_or((rest, "failed"));
                    logs.push(format!("[WARN] Appx {pkg} failed: {msg}"));
                }
            }
        }
        Err(e) => {
            logs.push(format!("[WARN] Batch Appx PowerShell execution failed: {e}"));
        }
    }
}

fn disable_services(svcs: &[&str], backup: &mut DebloatBackupFile, logs: &mut Vec<String>) {
    for svc in svcs {
        let prev = get_service_start_mode(svc);
        backup.services.push(ServiceBackupEntry {
            name: (*svc).to_string(),
            previous_start: prev,
        });
        let _ = run_cmd("sc", &["stop", svc]);
        match run_cmd("sc", &["config", svc, "start=", "disabled"]) {
            Ok((0, _)) => logs.push(format!("[OK] Service disabled: {svc}")),
            Ok((code, out)) => logs.push(format!("[SKIP] Service {svc} (code {code}): {out}")),
            Err(e) => logs.push(format!("[WARN] Service {svc}: {e}")),
        }
    }
}

pub fn apply_debloat_tweaks(
    backup_dir: &Path,
    tweak_ids: &[String],
    dry_run: bool,
    is_admin: bool,
) -> Result<DebloatRunResult, String> {
    let mut logs = Vec::new();
    let mut applied_count = 0usize;
    let mut skipped_count = 0usize;
    let mut warning_count = 0usize;

    let mut backup = DebloatBackupFile {
        created_at: Utc::now().to_rfc3339(),
        registry: Vec::new(),
        services: Vec::new(),
        tasks: Vec::new(),
        removed_appx: Vec::new(),
    };
    let mut pending_appx: Vec<(&'static str, bool)> = Vec::new();

    for id in tweak_ids {
        let Some(spec) = TWEAK_SPECS.iter().find(|t| t.id == id) else {
            skipped_count += 1;
            logs.push(format!("[SKIP] Unknown tweak id: {id}"));
            continue;
        };

        if spec.requires_admin && !is_admin && !dry_run {
            warning_count += 1;
            logs.push(format!(
                "[WARN] {} requires Administrator mode; skipped.",
                spec.name
            ));
            continue;
        }

        if dry_run {
            applied_count += 1;
            logs.push(format!("[DRY-RUN] Would apply {} ({})", spec.name, spec.id));
            continue;
        }

        if let Some(reg) = &spec.reg {
            record_reg_backup(&mut backup, reg.hive, reg.subkey, reg.name);
            match write_dword(reg.hive.as_hkey(), reg.subkey, reg.name, reg.target) {
                Ok(()) => {
                    applied_count += 1;
                    logs.push(format!(
                        "[OK] {}\\{} = {}",
                        reg.subkey, reg.name, reg.target
                    ));
                }
                Err(e) => {
                    warning_count += 1;
                    logs.push(format!("[WARN] {}: {e}", spec.name));
                }
            }
            continue;
        }

        match spec.id {
            "widgets" => {
                pending_appx.push(("MicrosoftWindows.Client.WebExperience", false));
                applied_count += 1;
            }
            "telemetry-tasks" => {
                for task in TELEMETRY_TASKS {
                    let was_enabled = !is_task_disabled(task);
                    backup.tasks.push(TaskBackupEntry {
                        task_path: (*task).to_string(),
                        was_enabled,
                    });
                    match run_cmd("schtasks", &["/Change", "/TN", task, "/Disable"]) {
                        Ok((0, _)) => logs.push(format!("[OK] Disabled task {task}")),
                        Ok((_, out)) => logs.push(format!("[SKIP] Task {task}: {out}")),
                        Err(e) => logs.push(format!("[WARN] Task {task}: {e}")),
                    }
                }
                applied_count += 1;
            }
            "ultimate-perf" => {
                let _ = run_cmd(
                    "powercfg",
                    &["-duplicatescheme", "e9a42b02-d5df-448d-aa00-03f14749eb61"],
                );
                match run_cmd(
                    "powercfg",
                    &["/setactive", "e9a42b02-d5df-448d-aa00-03f14749eb61"],
                ) {
                    Ok((0, _)) => {
                        applied_count += 1;
                        logs.push("[OK] Ultimate Performance power plan activated".to_string());
                    }
                    Ok((_, out)) => {
                        warning_count += 1;
                        logs.push(format!("[WARN] powercfg: {out}"));
                    }
                    Err(e) => {
                        warning_count += 1;
                        logs.push(format!("[WARN] powercfg: {e}"));
                    }
                }
            }
            "disable-hibernate" => match run_cmd("powercfg", &["/hibernate", "off"]) {
                Ok((0, _)) => {
                    applied_count += 1;
                    logs.push("[OK] Hibernate disabled (hiberfil.sys removed)".to_string());
                }
                Ok((_, out)) => {
                    warning_count += 1;
                    logs.push(format!("[WARN] powercfg /hibernate off: {out}"));
                }
                Err(e) => {
                    warning_count += 1;
                    logs.push(format!("[WARN] {e}"));
                }
            },
            "disable-reserved-storage" => {
                for name in RESERVE_VALUES {
                    record_reg_backup(&mut backup, RegHiveKind::Hklm, RESERVE_PATH, name);
                    let _ = write_dword(HKEY_LOCAL_MACHINE, RESERVE_PATH, name, 0);
                }
                let _ = run_cmd(
                    "DISM",
                    &["/Online", "/Set-ReservedStorageState", "/State:Disabled"],
                );
                applied_count += 1;
                logs.push("[OK] Reserved Storage disabled".to_string());
            }
            "safe-appx" => {
                for &pkg in SAFE_APPX {
                    pending_appx.push((pkg, false));
                }
                applied_count += 1;
            }
            "xbox-debloat" => {
                for &pkg in XBOX_APPX {
                    pending_appx.push((pkg, false));
                }
                for &pkg in XBOX_ALL_USERS_APPX {
                    pending_appx.push((pkg, true));
                }
                disable_services(XBOX_SERVICES, &mut backup, &mut logs);
                applied_count += 1;
            }
            "telemetry-services" => {
                disable_services(TELEMETRY_SERVICES, &mut backup, &mut logs);
                applied_count += 1;
            }
            "svchost-merge" => {
                let mut sys = System::new();
                sys.refresh_memory();
                let target_kb = compute_svchost_target_kb(sys.total_memory());
                let subkey = r"SYSTEM\CurrentControlSet\Control";
                let name = "SvcHostSplitThresholdInKB";
                record_reg_backup(&mut backup, RegHiveKind::Hklm, subkey, name);
                match write_dword(HKEY_LOCAL_MACHINE, subkey, name, target_kb) {
                    Ok(()) => {
                        applied_count += 1;
                        logs.push(format!("[OK] SvcHostSplitThresholdInKB = {target_kb} KB"));
                    }
                    Err(e) => {
                        warning_count += 1;
                        logs.push(format!("[WARN] svchost-merge: {e}"));
                    }
                }
            }
            _ => {
                skipped_count += 1;
            }
        }
    }

    flush_appx_removals(&pending_appx, &mut backup, &mut logs);

    let mut backup_file = None;
    if !dry_run && (!backup.registry.is_empty() || !backup.services.is_empty() || !backup.tasks.is_empty() || !backup.removed_appx.is_empty()) {
        fs::create_dir_all(backup_dir).map_err(|e| e.to_string())?;
        let fname = format!("backup_{}.json", Utc::now().format("%Y%m%d_%H%M%S"));
        let path: PathBuf = backup_dir.join(&fname);
        let json = serde_json::to_string_pretty(&backup).map_err(|e| e.to_string())?;
        fs::write(&path, json).map_err(|e| e.to_string())?;
        backup_file = Some(fname);
    }

    Ok(DebloatRunResult {
        dry_run,
        applied_count,
        skipped_count,
        warning_count,
        backup_file,
        logs,
    })
}

pub fn revert_last_debloat_backup(backup_dir: &Path) -> Result<DebloatRunResult, String> {
    let backups = list_debloat_backups(backup_dir);
    let Some(latest) = backups.first() else {
        return Err("No debloat backup found to revert.".to_string());
    };
    let path = backup_dir.join(&latest.filename);
    let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let parsed: DebloatBackupFile = serde_json::from_str(&raw).map_err(|e| e.to_string())?;

    let mut logs = Vec::new();
    let mut applied_count = 0usize;
    let mut warning_count = 0usize;

    for entry in &parsed.registry {
        let root = if entry.hive.eq_ignore_ascii_case("HKCU") {
            HKEY_CURRENT_USER
        } else {
            HKEY_LOCAL_MACHINE
        };
        let res = match (entry.existed, entry.previous_value) {
            (true, Some(val)) => write_dword(root, &entry.subkey, &entry.name, val),
            _ => delete_value(root, &entry.subkey, &entry.name),
        };
        match res {
            Ok(()) => {
                applied_count += 1;
                logs.push(format!("[REVERT] {}\\{}", entry.subkey, entry.name));
            }
            Err(e) => {
                warning_count += 1;
                logs.push(format!("[WARN] {}\\{}: {e}", entry.subkey, entry.name));
            }
        }
    }

    for svc in &parsed.services {
        match run_cmd("sc", &["config", &svc.name, "start=", &svc.previous_start]) {
            Ok((0, _)) => {
                applied_count += 1;
                logs.push(format!(
                    "[REVERT] Service {} -> {}",
                    svc.name, svc.previous_start
                ));
            }
            Ok((_, out)) => {
                warning_count += 1;
                logs.push(format!("[WARN] Service {}: {out}", svc.name));
            }
            Err(e) => {
                warning_count += 1;
                logs.push(format!("[WARN] Service {}: {e}", svc.name));
            }
        }
    }

    for task in &parsed.tasks {
        if task.was_enabled {
            match run_cmd("schtasks", &["/Change", "/TN", &task.task_path, "/Enable"]) {
                Ok((0, _)) => {
                    applied_count += 1;
                    logs.push(format!("[REVERT] Re-enabled task {}", task.task_path));
                }
                Ok((_, out)) => {
                    warning_count += 1;
                    logs.push(format!("[WARN] Task {}: {out}", task.task_path));
                }
                Err(e) => {
                    warning_count += 1;
                    logs.push(format!("[WARN] Task {}: {e}", task.task_path));
                }
            }
        }
    }

    if !parsed.removed_appx.is_empty() {
        logs.push(format!(
            "[NOTE] Removed Appx packages ({}) require reinstall from Microsoft Store if needed.",
            parsed.removed_appx.join(", ")
        ));
    }

    Ok(DebloatRunResult {
        dry_run: false,
        applied_count,
        skipped_count: 0,
        warning_count,
        backup_file: Some(latest.filename.clone()),
        logs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_preset_ids_exist_in_tweak_catalog() {
        let valid: HashSet<&str> = TWEAK_SPECS.iter().map(|t| t.id).collect();
        for preset in build_presets() {
            for id in &preset.tweak_ids {
                assert!(
                    valid.contains(id.as_str()),
                    "Preset '{}' references unknown tweak '{}'",
                    preset.id,
                    id
                );
            }
        }
    }

    #[test]
    fn svchost_target_matches_ram_in_kb() {
        assert_eq!(compute_svchost_target_kb(16 * 1024 * 1024 * 1024), 16_777_216);
    }

    #[test]
    fn backup_roundtrip_works_in_temp_dir() {
        let dir = std::env::temp_dir().join(format!("bakwan_debloat_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let backup = DebloatBackupFile {
            created_at: "2026-12-28T00:00:00Z".to_string(),
            registry: vec![RegBackupEntry {
                hive: "HKCU".to_string(),
                subkey: r"Software\Test".to_string(),
                name: "Val".to_string(),
                existed: false,
                previous_value: None,
            }],
            services: vec![],
            tasks: vec![],
            removed_appx: vec![],
        };
        let path = dir.join("backup_20261228_000000.json");
        fs::write(&path, serde_json::to_string_pretty(&backup).unwrap()).unwrap();

        let list = list_debloat_backups(&dir);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].entry_count, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_appx_script_deduplicates_and_formats_all_users() {
        let script = build_batch_appx_script(&[
            ("Pkg.One", false),
            ("Pkg.One", false),
            ("Pkg.Xbox", true),
        ]);
        assert_eq!(script.matches("Pkg.One").count(), 4);
        assert!(script.contains("-AllUsers -Name 'Pkg.Xbox'"));
        assert!(script.contains("OK|Pkg.One"));
    }
}
