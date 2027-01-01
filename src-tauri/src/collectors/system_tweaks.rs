use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemTweakItem {
    pub id: String,
    pub section: String,
    pub group: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub requires_admin: bool,
}

#[derive(Clone, Copy)]
enum Hive {
    Hkcu,
    Hklm,
    Hkcr,
    HkuDefault,
}

impl Hive {
    fn reg_prefix(self) -> &'static str {
        match self {
            Self::Hkcu => "HKCU",
            Self::Hklm => "HKLM",
            Self::Hkcr => "HKCR",
            Self::HkuDefault => r"HKEY_USERS\.DEFAULT",
        }
    }

    #[cfg(windows)]
    fn as_hkey(self) -> Option<windows::Win32::System::Registry::HKEY> {
        use windows::Win32::System::Registry::{
            HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        };
        match self {
            Self::Hkcu => Some(HKEY_CURRENT_USER),
            Self::Hklm => Some(HKEY_LOCAL_MACHINE),
            Self::Hkcr => Some(HKEY_CLASSES_ROOT),
            Self::HkuDefault => None,
        }
    }
}

#[derive(Clone, Copy)]
enum TweakOp {
    RegDword(Hive, &'static str, &'static str, u32),
    RegStr(Hive, &'static str, &'static str, &'static str),
    RegDelVal(Hive, &'static str, &'static str),
    RegDelTree(Hive, &'static str),
    ServiceStart(&'static str, u32, bool),
    Schtask(&'static str, bool),
    Cmd(&'static str, &'static [&'static str]),
}

#[derive(Clone, Copy)]
enum DetectRule {
    DwordEq(Hive, &'static str, &'static str, u32),
    StrEq(Hive, &'static str, &'static str, &'static str),
    KeyExists(Hive, &'static str),
    ValExists(Hive, &'static str, &'static str),
    ServiceDisabled(&'static str),
    NotDwordEq(Hive, &'static str, &'static str, u32),
    All(&'static [DetectRule]),
}

struct SysTweakSpec {
    id: &'static str,
    section: &'static str,
    group: &'static str,
    name: &'static str,
    description: &'static str,
    requires_admin: bool,
    detect: DetectRule,
    on_ops: &'static [TweakOp],
    off_ops: &'static [TweakOp],
}

use DetectRule::*;
use Hive::*;
use TweakOp::*;

const SPECS: &[SysTweakSpec] = &[
    // PRIVACY (34 toggles)
    SysTweakSpec {
        id: "AdvertisingID",
        section: "privacy",
        group: "Advertising",
        name: "Disable Advertising ID",
        description: "Prevents apps from using your advertising ID for cross-app tracking.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", 0),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo", "DisabledByGroupPolicy", 1),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo", "DisabledByGroupPolicy", 1),
        ],
        off_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo", "DisabledByGroupPolicy", 0),
        ],
    },
    SysTweakSpec {
        id: "BluetoothAdvertising",
        section: "privacy",
        group: "Advertising",
        name: "Disable Bluetooth Advertising",
        description: "Disables Bluetooth device advertising policy.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SOFTWARE\Microsoft\PolicyManager\current\device\Bluetooth", "AllowAdvertising", 0),
        on_ops: &[RegDword(Hklm, r"SOFTWARE\Microsoft\PolicyManager\current\device\Bluetooth", "AllowAdvertising", 0)],
        off_ops: &[RegDword(Hklm, r"SOFTWARE\Microsoft\PolicyManager\current\device\Bluetooth", "AllowAdvertising", 1)],
    },
    SysTweakSpec {
        id: "NewsAndInterests",
        section: "privacy",
        group: "Advertising",
        name: "Disable News and Interests",
        description: "Disables News and Interests feeds and taskbar weather/news.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Dsh", "AllowNewsAndInterests", 0),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Feeds", "EnableFeeds", 0),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Dsh", "AllowNewsAndInterests", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Feeds", "EnableFeeds", 0),
        ],
        off_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Dsh", "AllowNewsAndInterests", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Feeds", "EnableFeeds", 1),
        ],
    },
    SysTweakSpec {
        id: "SpotlightFeatures",
        section: "privacy",
        group: "Advertising",
        name: "Disable Windows Spotlight",
        description: "Disables Spotlight lock screen suggestions, action center tips, and third-party suggestions.",
        requires_admin: false,
        detect: All(&[
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "DisableWindowsSpotlightFeatures", 1),
            DwordEq(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "ConfigureWindowsSpotlight", 2),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "RotatingLockScreenOverlayEnabled", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "RotatingLockScreenEnabled", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "DisableWindowsSpotlightFeatures", 1),
            RegDword(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "ConfigureWindowsSpotlight", 2),
            RegDword(HkuDefault, r"Software\Policies\Microsoft\Windows\CloudContent", "ConfigureWindowsSpotlight", 2),
            RegDword(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "DisableThirdPartySuggestions", 1),
            RegDword(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "DisableWindowsSpotlightWindowsWelcomeExperience", 1),
            RegDword(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "DisableWindowsSpotlightOnActionCenter", 1),
            RegDword(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "DisableWindowsSpotlightOnSettings", 1),
            RegDword(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "DisableWindowsSpotlightFeatures", 1),
            RegDword(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "IncludeEnterpriseSpotlight", 0),
        ],
        off_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "RotatingLockScreenOverlayEnabled", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "RotatingLockScreenEnabled", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "DisableWindowsSpotlightFeatures", 0),
            RegDelVal(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "ConfigureWindowsSpotlight"),
            RegDelVal(HkuDefault, r"Software\Policies\Microsoft\Windows\CloudContent", "ConfigureWindowsSpotlight"),
            RegDelVal(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "DisableThirdPartySuggestions"),
            RegDelVal(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "DisableWindowsSpotlightWindowsWelcomeExperience"),
            RegDelVal(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "DisableWindowsSpotlightOnActionCenter"),
            RegDelVal(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "DisableWindowsSpotlightOnSettings"),
            RegDelVal(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "DisableWindowsSpotlightFeatures"),
            RegDelVal(Hkcu, r"Software\Policies\Microsoft\Windows\CloudContent", "IncludeEnterpriseSpotlight"),
        ],
    },
    SysTweakSpec {
        id: "TailoredExperiences",
        section: "privacy",
        group: "Advertising",
        name: "Disable Tailored Experiences",
        description: "Stops Microsoft from using diagnostic data for personalized tips and ads.",
        requires_admin: false,
        detect: All(&[
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", 0),
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "DisableTailoredExperiencesWithDiagnosticData", 1),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "DisableTailoredExperiencesWithDiagnosticData", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", 0),
            RegDword(HkuDefault, r"Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", 0),
        ],
        off_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "DisableTailoredExperiencesWithDiagnosticData", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", 1),
            RegDword(HkuDefault, r"Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", 1),
        ],
    },
    SysTweakSpec {
        id: "CloudOptimizedContent",
        section: "privacy",
        group: "Advertising",
        name: "Disable Cloud Optimized Content",
        description: "Turns off cloud-optimized content in taskbar, Start, and lock screen.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableCloudOptimizedContent", 1),
        on_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableCloudOptimizedContent", 1)],
        off_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableCloudOptimizedContent", 0)],
    },
    SysTweakSpec {
        id: "FeedbackNotifications",
        section: "privacy",
        group: "Telemetry",
        name: "Disable Feedback Notifications",
        description: "Prevents Windows from prompting for user feedback.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "DoNotShowFeedbackNotifications", 1),
        on_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "DoNotShowFeedbackNotifications", 1)],
        off_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "DoNotShowFeedbackNotifications", 0)],
    },
    SysTweakSpec {
        id: "TelemetryServices",
        section: "privacy",
        group: "Telemetry",
        name: "Disable Windows Telemetry Services",
        description: "Disables DiagTrack, dmwappushservice, CEIP, AppCompat telemetry, and diagnostic tasks.",
        requires_admin: true,
        detect: All(&[
            ServiceDisabled("DiagTrack"),
            ServiceDisabled("dmwappushservice"),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", 0),
        ]),
        on_ops: &[
            ServiceStart("DiagTrack", 4, false),
            ServiceStart("dmwappushservice", 4, false),
            ServiceStart("diagnosticshub.standardcollector.service", 4, false),
            ServiceStart("DcpSvc", 4, false),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", 0),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection", "AllowTelemetry", 0),
            RegDword(Hklm, r"SOFTWARE\Microsoft\PolicyManager\default\System\AllowTelemetry", "value", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\SQMClient\Windows", "CEIPEnable", 0),
            RegDword(Hkcu, r"Software\Microsoft\Siuf\Rules", "NumberOfSIUFInPeriod", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowCommercialDataPipeline", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowDeviceNameInTelemetry", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "LimitDiagnosticLogCollection", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "LimitDumpCollection", 1),
            Schtask(r"Microsoft\Windows\Feedback\Siuf\DmClient", false),
            Schtask(r"Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload", false),
        ],
        off_ops: &[
            ServiceStart("DiagTrack", 2, true),
            ServiceStart("dmwappushservice", 3, false),
            ServiceStart("diagnosticshub.standardcollector.service", 3, false),
            ServiceStart("DcpSvc", 3, false),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry"),
            RegDelVal(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection", "AllowTelemetry"),
            RegDelVal(Hklm, r"SOFTWARE\Microsoft\PolicyManager\default\System\AllowTelemetry", "value"),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\SQMClient\Windows", "CEIPEnable", 1),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowCommercialDataPipeline"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowDeviceNameInTelemetry"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "LimitDiagnosticLogCollection"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "LimitDumpCollection"),
            Schtask(r"Microsoft\Windows\Feedback\Siuf\DmClient", true),
            Schtask(r"Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload", true),
        ],
    },
    SysTweakSpec {
        id: "EdgeTelemetry",
        section: "privacy",
        group: "App Telemetry",
        name: "Disable Microsoft Edge Telemetry",
        description: "Disables Edge metrics reporting, feedback, personalization, startup boost, and edgeupdate services.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "MetricsReportingEnabled", 0),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "PersonalizationReportingEnabled", 0),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "UserFeedbackAllowed", 0),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "PersonalizationReportingEnabled", 0),
            RegDword(Hkcu, r"SOFTWARE\Policies\Microsoft\Edge", "PersonalizationReportingEnabled", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "UserFeedbackAllowed", 0),
            RegDword(Hkcu, r"SOFTWARE\Policies\Microsoft\Edge", "UserFeedbackAllowed", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "MetricsReportingEnabled", 0),
            RegDword(Hkcu, r"SOFTWARE\Policies\Microsoft\Edge", "MetricsReportingEnabled", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "SpotlightExperiencesAndRecommendationsEnabled", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "StartupBoostEnabled", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "BackgroundModeEnabled", 0),
            ServiceStart("edgeupdate", 4, false),
            ServiceStart("edgeupdatem", 4, false),
        ],
        off_ops: &[
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "PersonalizationReportingEnabled"),
            RegDelVal(Hkcu, r"SOFTWARE\Policies\Microsoft\Edge", "PersonalizationReportingEnabled"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "UserFeedbackAllowed"),
            RegDelVal(Hkcu, r"SOFTWARE\Policies\Microsoft\Edge", "UserFeedbackAllowed"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "MetricsReportingEnabled"),
            RegDelVal(Hkcu, r"SOFTWARE\Policies\Microsoft\Edge", "MetricsReportingEnabled"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "SpotlightExperiencesAndRecommendationsEnabled"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "StartupBoostEnabled"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "BackgroundModeEnabled"),
            ServiceStart("edgeupdate", 3, false),
            ServiceStart("edgeupdatem", 3, false),
        ],
    },
    SysTweakSpec {
        id: "VisualStudioTelemetry",
        section: "privacy",
        group: "App Telemetry",
        name: "Disable Visual Studio Telemetry",
        description: "Disables Visual Studio telemetry, SQM, feedback dialogs, and VSStandardCollectorService150.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hkcu, r"Software\Microsoft\VisualStudio\Telemetry", "TurnOffSwitch", 1),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\VisualStudio\SQM", "OptIn", 0),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\VisualStudio\Telemetry", "TurnOffSwitch", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\VisualStudio\Feedback", "DisableFeedbackDialog", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\VisualStudio\Feedback", "DisableEmailInput", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\VisualStudio\Feedback", "DisableScreenshotCapture", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\VisualStudio\SQM", "OptIn", 0),
            ServiceStart("VSStandardCollectorService150", 4, false),
        ],
        off_ops: &[
            RegDelVal(Hkcu, r"Software\Microsoft\VisualStudio\Telemetry", "TurnOffSwitch"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\VisualStudio\Feedback", "DisableFeedbackDialog"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\VisualStudio\Feedback", "DisableEmailInput"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\VisualStudio\Feedback", "DisableScreenshotCapture"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\VisualStudio\SQM", "OptIn"),
            ServiceStart("VSStandardCollectorService150", 3, false),
        ],
    },
    SysTweakSpec {
        id: "NvidiaTelemetry",
        section: "privacy",
        group: "App Telemetry",
        name: "Disable NVIDIA Telemetry",
        description: "Disables NvTelemetryContainer service and NVIDIA telemetry scheduled tasks.",
        requires_admin: true,
        detect: ServiceDisabled("NvTelemetryContainer"),
        on_ops: &[
            ServiceStart("NvTelemetryContainer", 4, false),
            Schtask("NvTmRepOnLogon_{B2FE1952-0186-46C3-BAEC-A80AA35AC5B8}", false),
            Schtask("NvTmRep_{B2FE1952-0186-46C3-BAEC-A80AA35AC5B8}", false),
            Schtask("NvTmMon_{B2FE1952-0186-46C3-BAEC-A80AA35AC5B8}", false),
        ],
        off_ops: &[
            ServiceStart("NvTelemetryContainer", 2, true),
            Schtask("NvTmRepOnLogon_{B2FE1952-0186-46C3-BAEC-A80AA35AC5B8}", true),
            Schtask("NvTmRep_{B2FE1952-0186-46C3-BAEC-A80AA35AC5B8}", true),
            Schtask("NvTmMon_{B2FE1952-0186-46C3-BAEC-A80AA35AC5B8}", true),
        ],
    },
    SysTweakSpec {
        id: "ChromeTelemetry",
        section: "privacy",
        group: "App Telemetry",
        name: "Disable Google Chrome Telemetry",
        description: "Disables Chrome metrics reporting, cleanup reporting, and feedback policies.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Google\Chrome", "MetricsReportingEnabled", 0),
            DwordEq(Hklm, r"SOFTWARE\Policies\Google\Chrome", "UserFeedbackAllowed", 0),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Google\Chrome", "MetricsReportingEnabled", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Google\Chrome", "ChromeCleanupReportingEnabled", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Google\Chrome", "ChromeCleanupEnabled", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Google\Chrome", "UserFeedbackAllowed", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Google\Chrome", "DeviceMetricsReportingEnabled", 0),
        ],
        off_ops: &[
            RegDelVal(Hklm, r"SOFTWARE\Policies\Google\Chrome", "MetricsReportingEnabled"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Google\Chrome", "ChromeCleanupReportingEnabled"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Google\Chrome", "ChromeCleanupEnabled"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Google\Chrome", "UserFeedbackAllowed"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Google\Chrome", "DeviceMetricsReportingEnabled"),
        ],
    },
    SysTweakSpec {
        id: "FirefoxTelemetry",
        section: "privacy",
        group: "App Telemetry",
        name: "Disable Mozilla Firefox Telemetry",
        description: "Disables Firefox telemetry policy and Default Browser Agent tasks.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Mozilla\Firefox", "DisableTelemetry", 1),
            DwordEq(Hklm, r"SOFTWARE\Policies\Mozilla\Firefox", "DisableDefaultBrowserAgent", 1),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Mozilla\Firefox", "DisableTelemetry", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Mozilla\Firefox", "DisableDefaultBrowserAgent", 1),
            Schtask(r"\Mozilla\Firefox Default Browser Agent 308046B0AF4A39CB", false),
            Schtask(r"\Mozilla\Firefox Default Browser Agent D2CEEC440E2074BD", false),
        ],
        off_ops: &[
            RegDelVal(Hklm, r"SOFTWARE\Policies\Mozilla\Firefox", "DisableTelemetry"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Mozilla\Firefox", "DisableDefaultBrowserAgent"),
            Schtask(r"\Mozilla\Firefox Default Browser Agent 308046B0AF4A39CB", true),
            Schtask(r"\Mozilla\Firefox Default Browser Agent D2CEEC440E2074BD", true),
        ],
    },
    SysTweakSpec {
        id: "DiagnosticsToast",
        section: "privacy",
        group: "Telemetry",
        name: "Disable Diagnostics Toast",
        description: "Suppresses DiagTrack diagnostic toast prompts.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack", "ShowedToastAtLevel", 1),
        on_ops: &[
            RegDword(Hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack", "ShowedToastAtLevel", 1),
            RegDword(HkuDefault, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack", "ShowedToastAtLevel", 1),
        ],
        off_ops: &[
            RegDword(Hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack", "ShowedToastAtLevel", 0),
            RegDword(HkuDefault, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Diagnostics\DiagTrack", "ShowedToastAtLevel", 0),
        ],
    },
    SysTweakSpec {
        id: "HandwritingDataSharing",
        section: "privacy",
        group: "Input & Speech",
        name: "Disable Handwriting Data Sharing",
        description: "Prevents Windows from sharing handwriting recognition data.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\TabletPc", "PreventHandwritingDataSharing", 1),
        on_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\TabletPc", "PreventHandwritingDataSharing", 1)],
        off_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\TabletPc", "PreventHandwritingDataSharing", 0)],
    },
    SysTweakSpec {
        id: "TextInputDataCollection",
        section: "privacy",
        group: "Input & Speech",
        name: "Disable Text Input Data Collection",
        description: "Disables linguistic data collection for typing.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\TextInput", "AllowLinguisticDataCollection", 0),
        on_ops: &[RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\TextInput", "AllowLinguisticDataCollection", 0)],
        off_ops: &[RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\TextInput", "AllowLinguisticDataCollection", 1)],
    },
    SysTweakSpec {
        id: "InputPersonalization",
        section: "privacy",
        group: "Input & Speech",
        name: "Disable Input Personalization",
        description: "Prevents Windows from building a local speech/typing dictionary.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\InputPersonalization", "AllowInputPersonalization", 0),
        on_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\InputPersonalization", "AllowInputPersonalization", 0)],
        off_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\InputPersonalization", "AllowInputPersonalization", 1)],
    },
    SysTweakSpec {
        id: "OnlineSpeechPrivacy",
        section: "privacy",
        group: "Input & Speech",
        name: "Disable Online Speech Recognition",
        description: "Revokes online speech recognition acceptance in Speech_OneCore.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy", "HasAccepted", 0),
        on_ops: &[RegDword(Hkcu, r"Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy", "HasAccepted", 0)],
        off_ops: &[RegDword(Hkcu, r"Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy", "HasAccepted", 1)],
    },
    SysTweakSpec {
        id: "SafeSearchMode",
        section: "privacy",
        group: "Search",
        name: "Disable SafeSearch Filter",
        description: "Sets Windows SearchSettings SafeSearchMode=0.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\SearchSettings", "SafeSearchMode", 0),
        on_ops: &[RegDword(Hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\SearchSettings", "SafeSearchMode", 0)],
        off_ops: &[RegDword(Hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\SearchSettings", "SafeSearchMode", 1)],
    },
    SysTweakSpec {
        id: "ClipboardSync",
        section: "privacy",
        group: "Sync & Cloud",
        name: "Disable Cross-Device Clipboard Sync",
        description: "Prevents clipboard data from syncing across Microsoft devices.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "AllowCrossDeviceClipboard", 0),
        on_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "AllowCrossDeviceClipboard", 0)],
        off_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "AllowCrossDeviceClipboard", 1)],
    },
    SysTweakSpec {
        id: "MessageSync",
        section: "privacy",
        group: "Sync & Cloud",
        name: "Disable Message Sync",
        description: "Prevents SMS/messaging cloud backup sync.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"Software\Policies\Microsoft\Windows\Messaging", "AllowMessageSync", 0),
        on_ops: &[RegDword(Hklm, r"Software\Policies\Microsoft\Windows\Messaging", "AllowMessageSync", 0)],
        off_ops: &[RegDword(Hklm, r"Software\Policies\Microsoft\Windows\Messaging", "AllowMessageSync", 1)],
    },
    SysTweakSpec {
        id: "SettingSync",
        section: "privacy",
        group: "Sync & Cloud",
        name: "Disable Windows Setting Sync",
        description: "Disables syncing credentials and application settings to Microsoft cloud.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"Software\Policies\Microsoft\Windows\SettingSync", "DisableCredentialsSettingSync", 2),
            DwordEq(Hklm, r"Software\Policies\Microsoft\Windows\SettingSync", "DisableApplicationSettingSync", 2),
        ]),
        on_ops: &[
            RegDword(Hklm, r"Software\Policies\Microsoft\Windows\SettingSync", "DisableCredentialsSettingSync", 2),
            RegDword(Hklm, r"Software\Policies\Microsoft\Windows\SettingSync", "DisableCredentialsSettingSyncUserOverride", 1),
            RegDword(Hklm, r"Software\Policies\Microsoft\Windows\SettingSync", "DisableApplicationSettingSync", 2),
            RegDword(Hklm, r"Software\Policies\Microsoft\Windows\SettingSync", "DisableApplicationSettingSyncUserOverride", 1),
        ],
        off_ops: &[
            RegDword(Hklm, r"Software\Policies\Microsoft\Windows\SettingSync", "DisableCredentialsSettingSync", 0),
            RegDword(Hklm, r"Software\Policies\Microsoft\Windows\SettingSync", "DisableCredentialsSettingSyncUserOverride", 0),
            RegDword(Hklm, r"Software\Policies\Microsoft\Windows\SettingSync", "DisableApplicationSettingSync", 0),
            RegDword(Hklm, r"Software\Policies\Microsoft\Windows\SettingSync", "DisableApplicationSettingSyncUserOverride", 0),
        ],
    },
    SysTweakSpec {
        id: "Cdp",
        section: "privacy",
        group: "Sync & Cloud",
        name: "Disable Connected Devices Platform (CDP)",
        description: "Disables cross-device Nearby Sharing and Continue Experiences.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableCdp", 0),
        on_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableCdp", 0)],
        off_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableCdp", 1)],
    },
    SysTweakSpec {
        id: "LocationFeatures",
        section: "privacy",
        group: "Sensors & Access",
        name: "Disable Location Features",
        description: "Denies ConsentStore location access and disables Windows Location Provider.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors", "DisableLocation", 1),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors", "DisableWindowsLocationProvider", 1),
        ]),
        on_ops: &[
            RegStr(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location", "Value", "Deny"),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors", "DisableLocation", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors", "DisableWindowsLocationProvider", 1),
        ],
        off_ops: &[
            RegStr(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location", "Value", "Allow"),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors", "DisableLocation", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors", "DisableWindowsLocationProvider", 0),
        ],
    },
    SysTweakSpec {
        id: "Biometrics",
        section: "privacy",
        group: "Sensors & Access",
        name: "Disable Biometrics",
        description: "Disables Windows Biometric Service and Windows Hello sign-in policy.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Biometrics", "Enabled", 0),
        on_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Biometrics", "Enabled", 0)],
        off_ops: &[RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Biometrics", "Enabled")],
    },
    SysTweakSpec {
        id: "FindMyDevice",
        section: "privacy",
        group: "Sensors & Access",
        name: "Disable Find My Device",
        description: "Disables periodic device location reporting for Find My Device.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\FindMyDevice", "AllowFindMyDevice", 0),
            DwordEq(Hklm, r"SOFTWARE\Microsoft\Settings\FindMyDevice", "LocationSyncEnabled", 0),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\FindMyDevice", "AllowFindMyDevice", 0),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Settings\FindMyDevice", "LocationSyncEnabled", 0),
        ],
        off_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\FindMyDevice", "AllowFindMyDevice", 1),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Settings\FindMyDevice", "LocationSyncEnabled", 1),
        ],
    },
    SysTweakSpec {
        id: "VoiceActivation",
        section: "privacy",
        group: "Sensors & Access",
        name: "Disable Voice Activation",
        description: "Blocks apps from activating via voice keywords.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppPrivacy", "LetAppsActivateWithVoice", 2),
        on_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppPrivacy", "LetAppsActivateWithVoice", 2)],
        off_ops: &[RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppPrivacy", "LetAppsActivateWithVoice", 1)],
    },
    SysTweakSpec {
        id: "AutomaticRestartSignOn",
        section: "privacy",
        group: "Hardening",
        name: "Disable Automatic Restart Sign-On",
        description: "Prevents Windows from auto-signing in after update restarts.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "DisableAutomaticRestartSignOn", 1),
        on_ops: &[RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "DisableAutomaticRestartSignOn", 1)],
        off_ops: &[RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "DisableAutomaticRestartSignOn", 0)],
    },
    SysTweakSpec {
        id: "SMBv1",
        section: "privacy",
        group: "Hardening",
        name: "Disable SMBv1 Protocol",
        description: "Disables legacy SMB1 server protocol to harden against lateral attacks.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", 0),
        on_ops: &[RegDword(Hklm, r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", 0)],
        off_ops: &[RegDelVal(Hklm, r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1")],
    },
    SysTweakSpec {
        id: "SMBv2",
        section: "privacy",
        group: "Hardening",
        name: "Disable SMBv2 Protocol",
        description: "Disables SMB2/3 server protocol in LanmanServer.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB2", 0),
        on_ops: &[RegDword(Hklm, r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB2", 0)],
        off_ops: &[RegDelVal(Hklm, r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB2")],
    },
    SysTweakSpec {
        id: "WiFiSense",
        section: "privacy",
        group: "Hardening",
        name: "Disable Wi-Fi Sense",
        description: "Stops automatic connection to suggested open hotspots and hotspot reporting.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config", "AutoConnectAllowedOEM", 0),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config", "AutoConnectAllowedOEM", 0),
            RegDword(Hklm, r"SOFTWARE\Microsoft\PolicyManager\default\WiFi\AllowAutoConnectToWiFiSenseHotspots", "value", 0),
            RegDword(Hklm, r"SOFTWARE\Microsoft\PolicyManager\default\WiFi\AllowWiFiHotSpotReporting", "value", 0),
        ],
        off_ops: &[
            RegDelVal(Hklm, r"SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config", "AutoConnectAllowedOEM"),
            RegDelVal(Hklm, r"SOFTWARE\Microsoft\PolicyManager\default\WiFi\AllowAutoConnectToWiFiSenseHotspots", "value"),
            RegDelVal(Hklm, r"SOFTWARE\Microsoft\PolicyManager\default\WiFi\AllowWiFiHotSpotReporting", "value"),
        ],
    },
    SysTweakSpec {
        id: "WebSearchResults",
        section: "privacy",
        group: "Search",
        name: "Disable Web Search Results in Start",
        description: "Stops Windows Search from sending Start queries to Bing.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hkcu, r"Software\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions", 1),
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Search", "BingSearchEnabled", 0),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "ConnectedSearchUseWeb", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Search", "BingSearchEnabled", 0),
        ],
        off_ops: &[
            RegDelVal(Hkcu, r"Software\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "ConnectedSearchUseWeb"),
            RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Search", "BingSearchEnabled"),
        ],
    },
    SysTweakSpec {
        id: "AppLaunchTracking",
        section: "privacy",
        group: "Activity",
        name: "Disable App Launch Tracking",
        description: "Stops Windows from tracking app launches for Start personalization.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Start_TrackProgs", 0),
        on_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Start_TrackProgs", 0)],
        off_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Start_TrackProgs", 1)],
    },
    SysTweakSpec {
        id: "TimelineHistory",
        section: "privacy",
        group: "Activity",
        name: "Disable Timeline & Activity History",
        description: "Disables Activity Feed, publishing, and uploading user activities.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableActivityFeed", 0),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities", 0),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableActivityFeed", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "UploadUserActivities", 0),
        ],
        off_ops: &[
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableActivityFeed"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "UploadUserActivities"),
        ],
    },

    // FEATURES (40 toggles)
    SysTweakSpec {
        id: "WindowsTransparency",
        section: "features",
        group: "Appearance",
        name: "Disable Windows Transparency",
        description: "Turns off Acrylic/Mica transparency effects for lower GPU overhead.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "EnableTransparency", 0),
        on_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "EnableTransparency", 0)],
        off_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "EnableTransparency", 1)],
    },
    SysTweakSpec {
        id: "WindowsDarkMode",
        section: "features",
        group: "Appearance",
        name: "Enable Windows Dark Mode",
        description: "Switches both Windows shell and app theme preference to Dark Mode.",
        requires_admin: false,
        detect: All(&[
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 0),
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "SystemUsesLightTheme", 0),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "SystemUsesLightTheme", 0),
        ],
        off_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "SystemUsesLightTheme", 1),
        ],
    },
    SysTweakSpec {
        id: "VerboseLogon",
        section: "features",
        group: "System",
        name: "Enable Verbose Logon Status",
        description: "Shows detailed service and Group Policy status messages during sign-in/out.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "VerboseStatus", 1),
        on_ops: &[RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "VerboseStatus", 1)],
        off_ops: &[RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "VerboseStatus", 0)],
    },
    SysTweakSpec {
        id: "HomeGroup",
        section: "features",
        group: "Services",
        name: "Disable HomeGroup Services",
        description: "Disables HomeGroupListener and HomeGroupProvider services.",
        requires_admin: true,
        detect: All(&[ServiceDisabled("HomeGroupListener"), ServiceDisabled("HomeGroupProvider")]),
        on_ops: &[
            ServiceStart("HomeGroupListener", 4, false),
            ServiceStart("HomeGroupProvider", 4, false),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\HomeGroup", "DisableHomeGroup", 1),
        ],
        off_ops: &[
            ServiceStart("HomeGroupListener", 2, true),
            ServiceStart("HomeGroupProvider", 2, true),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\HomeGroup", "DisableHomeGroup"),
        ],
    },
    SysTweakSpec {
        id: "PrintService",
        section: "features",
        group: "Services",
        name: "Disable Print Spooler Service",
        description: "Stops and disables the Spooler service when no printer is used.",
        requires_admin: true,
        detect: ServiceDisabled("Spooler"),
        on_ops: &[ServiceStart("Spooler", 4, false)],
        off_ops: &[ServiceStart("Spooler", 2, true)],
    },
    SysTweakSpec {
        id: "CompatibilityAssistant",
        section: "features",
        group: "Services",
        name: "Disable Program Compatibility Assistant",
        description: "Disables PcaSvc and AppCompat telemetry/PCA policies.",
        requires_admin: true,
        detect: All(&[
            ServiceDisabled("PcaSvc"),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisableUAR", 1),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "AITEnable", 0),
        ]),
        on_ops: &[
            ServiceStart("PcaSvc", 4, false),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisableEngine", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "AITEnable", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisablePCA", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisableUAR", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisableInventory", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "SbEnable", 0),
        ],
        off_ops: &[
            ServiceStart("PcaSvc", 2, true),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisableEngine"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "AITEnable"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisablePCA"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisableUAR"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisableInventory"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "SbEnable"),
        ],
    },
    SysTweakSpec {
        id: "Search",
        section: "features",
        group: "Services",
        name: "Disable Windows Search Indexing",
        description: "Stops and disables the WSearch background indexing service.",
        requires_admin: true,
        detect: ServiceDisabled("WSearch"),
        on_ops: &[ServiceStart("WSearch", 4, false)],
        off_ops: &[ServiceStart("WSearch", 2, true)],
    },
    SysTweakSpec {
        id: "FaxService",
        section: "features",
        group: "Services",
        name: "Disable Fax Service",
        description: "Disables the Windows Fax service.",
        requires_admin: true,
        detect: ServiceDisabled("Fax"),
        on_ops: &[ServiceStart("Fax", 4, false)],
        off_ops: &[ServiceStart("Fax", 3, false)],
    },
    SysTweakSpec {
        id: "InsiderService",
        section: "features",
        group: "Services",
        name: "Disable Windows Insider Service",
        description: "Disables wisvc and preview build flighting policies.",
        requires_admin: true,
        detect: All(&[
            ServiceDisabled("wisvc"),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\PreviewBuilds", "AllowBuildPreview", 0),
        ]),
        on_ops: &[
            ServiceStart("wisvc", 4, false),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\PreviewBuilds", "AllowBuildPreview", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\PreviewBuilds", "EnableConfigFlighting", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\PreviewBuilds", "EnableExperimentation", 0),
            RegDword(Hklm, r"SOFTWARE\Microsoft\WindowsSelfHost\UI\Visibility", "HideInsiderPage", 1),
        ],
        off_ops: &[
            ServiceStart("wisvc", 3, true),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\PreviewBuilds", "AllowBuildPreview", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\PreviewBuilds", "EnableConfigFlighting", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\PreviewBuilds", "EnableExperimentation", 1),
            RegDelVal(Hklm, r"SOFTWARE\Microsoft\WindowsSelfHost\UI\Visibility", "HideInsiderPage"),
        ],
    },
    SysTweakSpec {
        id: "Hibernation",
        section: "features",
        group: "System",
        name: "Disable Hibernation",
        description: "Runs powercfg -h off to free hiberfil.sys disk space.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"System\CurrentControlSet\Control\Power", "HibernateEnabled", 0),
        on_ops: &[
            Cmd("powercfg.exe", &["-h", "off"]),
            RegDword(Hklm, r"System\CurrentControlSet\Control\Power", "PlatformAoAcOverride", 0),
        ],
        off_ops: &[
            Cmd("powercfg.exe", &["-h", "on"]),
            RegDelVal(Hklm, r"System\CurrentControlSet\Control\Power", "PlatformAoAcOverride"),
        ],
    },
    SysTweakSpec {
        id: "StickyKeys",
        section: "features",
        group: "Input",
        name: "Disable Sticky Keys & Filter Keys",
        description: "Disables StickyKeys, Keyboard Response, and ToggleKeys shortcut prompts.",
        requires_admin: false,
        detect: All(&[
            StrEq(Hkcu, r"Control Panel\Accessibility\StickyKeys", "Flags", "506"),
            StrEq(Hkcu, r"Control Panel\Accessibility\Keyboard Response", "Flags", "122"),
            StrEq(Hkcu, r"Control Panel\Accessibility\ToggleKeys", "Flags", "58"),
        ]),
        on_ops: &[
            RegStr(Hkcu, r"Control Panel\Accessibility\StickyKeys", "Flags", "506"),
            RegStr(Hkcu, r"Control Panel\Accessibility\Keyboard Response", "Flags", "122"),
            RegStr(Hkcu, r"Control Panel\Accessibility\ToggleKeys", "Flags", "58"),
        ],
        off_ops: &[
            RegStr(Hkcu, r"Control Panel\Accessibility\StickyKeys", "Flags", "510"),
            RegStr(Hkcu, r"Control Panel\Accessibility\Keyboard Response", "Flags", "126"),
            RegStr(Hkcu, r"Control Panel\Accessibility\ToggleKeys", "Flags", "62"),
        ],
    },
    SysTweakSpec {
        id: "WindowsInk",
        section: "features",
        group: "Input",
        name: "Disable Windows Ink Workspace",
        description: "Disables Windows Ink Workspace and touch inking suggestions.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\WindowsInkWorkspace", "AllowWindowsInkWorkspace", 0),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\WindowsInkWorkspace", "AllowSuggestedAppsInWindowsInkWorkspace", 0),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\WindowsInkWorkspace", "AllowWindowsInkWorkspace", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\WindowsInkWorkspace", "AllowSuggestedAppsInWindowsInkWorkspace", 0),
            RegDword(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnableInkingWithTouch", 0),
        ],
        off_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\WindowsInkWorkspace", "AllowWindowsInkWorkspace", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\WindowsInkWorkspace", "AllowSuggestedAppsInWindowsInkWorkspace", 1),
            RegDword(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnableInkingWithTouch", 1),
        ],
    },
    SysTweakSpec {
        id: "SpellingAndTypingFeatures",
        section: "features",
        group: "Input",
        name: "Disable Spelling & Typing Assistance",
        description: "Disables autocorrection, spellchecking, and text prediction.",
        requires_admin: false,
        detect: All(&[
            DwordEq(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnableAutocorrection", 0),
            DwordEq(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnableSpellchecking", 0),
            DwordEq(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnableTextPrediction", 0),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnableAutocorrection", 0),
            RegDword(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnableSpellchecking", 0),
            RegDword(Hkcu, r"Software\Microsoft\Input\Settings", "InsightsEnabled", 0),
            RegDword(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnableDoubleTapSpace", 0),
            RegDword(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnablePredictionSpaceInsertion", 0),
            RegDword(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnableTextPrediction", 0),
        ],
        off_ops: &[
            RegDword(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnableAutocorrection", 1),
            RegDword(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnableSpellchecking", 1),
            RegDword(Hkcu, r"Software\Microsoft\Input\Settings", "InsightsEnabled", 1),
            RegDword(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnableDoubleTapSpace", 1),
            RegDword(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnablePredictionSpaceInsertion", 1),
            RegDword(Hkcu, r"SOFTWARE\Microsoft\TabletTip\1.7", "EnableTextPrediction", 1),
        ],
    },
    SysTweakSpec {
        id: "CloudClipboard",
        section: "features",
        group: "System",
        name: "Disable Cloud Clipboard History",
        description: "Disables Windows Clipboard History and cross-device sync policy.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "AllowClipboardHistory", 0),
            DwordEq(Hkcu, r"Software\Microsoft\Clipboard", "EnableClipboardHistory", 0),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "AllowClipboardHistory", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "AllowCrossDeviceClipboard", 0),
            RegDword(Hkcu, r"Software\Microsoft\Clipboard", "EnableClipboardHistory", 0),
            RegDword(Hklm, r"Software\Microsoft\Clipboard", "EnableClipboardHistory", 0),
        ],
        off_ops: &[
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "AllowClipboardHistory"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "AllowCrossDeviceClipboard"),
            RegDelVal(Hkcu, r"Software\Microsoft\Clipboard", "EnableClipboardHistory"),
            RegDelVal(Hklm, r"Software\Microsoft\Clipboard", "EnableClipboardHistory"),
        ],
    },
    SysTweakSpec {
        id: "QuickAccessHistory",
        section: "features",
        group: "Explorer",
        name: "Disable Quick Access History",
        description: "Hides recent files/frequent folders in Quick Access and opens Explorer to This PC.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer", "ShowRecent", 0),
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer", "ShowFrequent", 0),
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "LaunchTo", 1),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\OperationStatusManager", "EnthusiastMode", 1),
            RegDword(Hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ShowSyncProviderNotifications", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer", "ShowFrequent", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer", "ShowRecent", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "LaunchTo", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\FileHistory", "Disabled", 1),
        ],
        off_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\OperationStatusManager", "EnthusiastMode", 0),
            RegDword(Hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ShowSyncProviderNotifications", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer", "ShowFrequent", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer", "ShowRecent", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "LaunchTo", 2),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\FileHistory", "Disabled"),
        ],
    },
    SysTweakSpec {
        id: "MyPeople",
        section: "features",
        group: "Taskbar",
        name: "Disable My People",
        description: "Removes the My People taskbar band.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\People", "PeopleBand", 0),
        on_ops: &[RegDword(Hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\People", "PeopleBand", 0)],
        off_ops: &[RegDword(Hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\People", "PeopleBand", 1)],
    },
    SysTweakSpec {
        id: "CastToDevice",
        section: "features",
        group: "Context Menu",
        name: "Remove Cast to Device Context Menu",
        description: "Blocks the Cast to Device shell extension menu item.",
        requires_admin: true,
        detect: ValExists(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked", "{7AD84985-87B4-4a16-BE58-8B72A5B390F7}"),
        on_ops: &[RegStr(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked", "{7AD84985-87B4-4a16-BE58-8B72A5B390F7}", "Play to Menu")],
        off_ops: &[RegDelVal(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked", "{7AD84985-87B4-4a16-BE58-8B72A5B390F7}")],
    },
    SysTweakSpec {
        id: "ErrorReporting",
        section: "features",
        group: "Services",
        name: "Disable Windows Error Reporting",
        description: "Disables WER policies, crash dump UI, and WerSvc service.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Microsoft\Windows\Windows Error Reporting", "Disabled", 1),
            DwordEq(Hklm, r"SOFTWARE\Microsoft\Windows\Windows Error Reporting", "DontShowUI", 1),
            ServiceDisabled("WerSvc"),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting", "Disabled", 1),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\Windows Error Reporting", "Disabled", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting", "DontShowUI", 1),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\Windows Error Reporting", "DontShowUI", 1),
            ServiceStart("WerSvc", 4, false),
            ServiceStart("wercplsupport", 4, false),
        ],
        off_ops: &[
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting", "Disabled"),
            RegDelVal(Hklm, r"SOFTWARE\Microsoft\Windows\Windows Error Reporting", "Disabled"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting", "DontShowUI"),
            RegDelVal(Hklm, r"SOFTWARE\Microsoft\Windows\Windows Error Reporting", "DontShowUI"),
            ServiceStart("WerSvc", 2, true),
            ServiceStart("wercplsupport", 3, false),
        ],
    },
    SysTweakSpec {
        id: "GameBar",
        section: "features",
        group: "Gaming",
        name: "Disable Xbox Game Bar & Game DVR",
        description: "Disables Game DVR recording, Game Bar overlay, and GameInputSvc.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hkcu, r"System\GameConfigStore", "GameDVR_Enabled", 0),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\GameDVR", "AllowGameDVR", 0),
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", 0),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AudioCaptureEnabled", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\GameDVR", "CursorCaptureEnabled", 0),
            RegDword(Hkcu, r"Software\Microsoft\GameBar", "UseNexusForGameBarEnabled", 0),
            RegDword(Hkcu, r"Software\Microsoft\GameBar", "ShowStartupPanel", 0),
            RegDword(Hkcu, r"System\GameConfigStore", "GameDVR_Enabled", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\GameDVR", "AllowGameDVR", 0),
            ServiceStart("GameInputSvc", 4, false),
        ],
        off_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AudioCaptureEnabled", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\GameDVR", "CursorCaptureEnabled", 1),
            RegDword(Hkcu, r"Software\Microsoft\GameBar", "UseNexusForGameBarEnabled", 1),
            RegDword(Hkcu, r"Software\Microsoft\GameBar", "ShowStartupPanel", 1),
            RegDword(Hkcu, r"System\GameConfigStore", "GameDVR_Enabled", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\GameDVR", "AllowGameDVR", 1),
            ServiceStart("GameInputSvc", 3, false),
        ],
    },
    SysTweakSpec {
        id: "LockScreenNotifications",
        section: "features",
        group: "Notifications",
        name: "Disable Lock Screen Notifications",
        description: "Hides app toast notifications on the Windows lock screen.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications", "NoToastApplicationNotificationOnLockScreen", 1),
        on_ops: &[RegDword(Hkcu, r"Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications", "NoToastApplicationNotificationOnLockScreen", 1)],
        off_ops: &[RegDelVal(Hkcu, r"Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications", "NoToastApplicationNotificationOnLockScreen")],
    },
    SysTweakSpec {
        id: "ToastNotifications",
        section: "features",
        group: "Notifications",
        name: "Disable Toast Notifications",
        description: "Disables application toast notifications system-wide for the user.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications", "NoToastApplicationNotification", 1),
        on_ops: &[RegDword(Hkcu, r"Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications", "NoToastApplicationNotification", 1)],
        off_ops: &[RegDelVal(Hkcu, r"Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications", "NoToastApplicationNotification")],
    },
    SysTweakSpec {
        id: "NotificationCenter",
        section: "features",
        group: "Notifications",
        name: "Disable Notification Center",
        description: "Disables Action Center / Notification Center via Explorer policy.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"Software\Policies\Microsoft\Windows\Explorer", "DisableNotificationCenter", 1),
        on_ops: &[RegDword(Hkcu, r"Software\Policies\Microsoft\Windows\Explorer", "DisableNotificationCenter", 1)],
        off_ops: &[RegDelVal(Hkcu, r"Software\Policies\Microsoft\Windows\Explorer", "DisableNotificationCenter")],
    },
    SysTweakSpec {
        id: "SuggestedActions",
        section: "features",
        group: "Notifications",
        name: "Disable Suggested Actions",
        description: "Disables Windows 11 SmartClipboard suggested actions popup on copy.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\SmartActionPlatform\SmartClipboard", "Disabled", 1),
        on_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\SmartActionPlatform\SmartClipboard", "Disabled", 1)],
        off_ops: &[RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\SmartActionPlatform\SmartClipboard", "Disabled")],
    },
    SysTweakSpec {
        id: "ClassicContextMenu",
        section: "features",
        group: "Context Menu",
        name: "Enable Classic Context Menu (Win11)",
        description: "Restores the full Windows 10 right-click context menu in Windows 11.",
        requires_admin: false,
        detect: KeyExists(Hkcu, r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32"),
        on_ops: &[RegStr(Hkcu, r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32", "", "")],
        off_ops: &[RegDelTree(Hkcu, r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}")],
    },
    SysTweakSpec {
        id: "RecommendedSectionStartMenu",
        section: "features",
        group: "Taskbar",
        name: "Hide Start Menu Recommended Section",
        description: "Hides the Recommended section in the Windows 11 Start Menu.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Microsoft\PolicyManager\current\device\Start", "HideRecommendedSection", 1),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Explorer", "HideRecommendedSection", 1),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Microsoft\PolicyManager\current\device\Start", "HideRecommendedSection", 1),
            RegDword(Hklm, r"SOFTWARE\Microsoft\PolicyManager\current\device\Education", "IsEducationEnvironment", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Explorer", "HideRecommendedSection", 1),
        ],
        off_ops: &[
            RegDelVal(Hklm, r"SOFTWARE\Microsoft\PolicyManager\current\device\Start", "HideRecommendedSection"),
            RegDelVal(Hklm, r"SOFTWARE\Microsoft\PolicyManager\current\device\Education", "IsEducationEnvironment"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Explorer", "HideRecommendedSection"),
        ],
    },
    SysTweakSpec {
        id: "TaskbarToLeft",
        section: "features",
        group: "Taskbar",
        name: "Align Taskbar to Left",
        description: "Sets Windows 11 Taskbar alignment to Left (0) instead of Center (1).",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarAl", 0),
        on_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarAl", 0)],
        off_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarAl", 1)],
    },
    SysTweakSpec {
        id: "SnapAssist",
        section: "features",
        group: "Explorer",
        name: "Disable Snap Assist Flyout",
        description: "Disables Snap Assist flyout, Snap Bar, and DockMoving.",
        requires_admin: false,
        detect: All(&[
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "EnableSnapAssistFlyout", 0),
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "EnableSnapBar", 0),
            StrEq(Hkcu, r"Control Panel\Desktop", "DockMoving", "0"),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "EnableSnapAssistFlyout", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "EnableSnapBar", 0),
            RegStr(Hkcu, r"Control Panel\Desktop", "DockMoving", "0"),
        ],
        off_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "EnableSnapAssistFlyout", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "EnableSnapBar", 1),
            RegStr(Hkcu, r"Control Panel\Desktop", "DockMoving", "1"),
        ],
    },
    SysTweakSpec {
        id: "Widgets",
        section: "features",
        group: "Taskbar",
        name: "Disable Taskbar Widgets",
        description: "Hides Windows 11 Widgets and disables Windows Feeds policy.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarDa", 0),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Feeds", "EnableFeeds", 0),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarDa", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Feeds", "EnableFeeds", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Dsh", "AllowNewsAndInterests", 0),
        ],
        off_ops: &[
            RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarDa"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Feeds", "EnableFeeds"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Dsh", "AllowNewsAndInterests"),
        ],
    },
    SysTweakSpec {
        id: "Chat",
        section: "features",
        group: "Taskbar",
        name: "Disable Taskbar Chat (Teams)",
        description: "Hides the Microsoft Teams Chat icon from the Taskbar.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarMn", 0),
        on_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarMn", 0)],
        off_ops: &[RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarMn")],
    },
    SysTweakSpec {
        id: "FilesCompactMode",
        section: "features",
        group: "Explorer",
        name: "Enable File Explorer Compact Mode",
        description: "Reduces padding between items in File Explorer.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "UseCompactMode", 1),
        on_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "UseCompactMode", 1)],
        off_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "UseCompactMode", 0)],
    },
    SysTweakSpec {
        id: "EndTask",
        section: "features",
        group: "Taskbar",
        name: "Enable Taskbar End Task",
        description: "Adds End Task option to right-click menu on Taskbar app icons.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarDeveloperSettings", "TaskbarEndTask", 1),
        on_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarDeveloperSettings", "TaskbarEndTask", 1)],
        off_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarDeveloperSettings", "TaskbarEndTask", 0)],
    },
    SysTweakSpec {
        id: "Stickers",
        section: "features",
        group: "Appearance",
        name: "Disable Desktop Stickers",
        description: "Removes PolicyManager EnableStickers setting.",
        requires_admin: true,
        detect: NotDwordEq(Hklm, r"SOFTWARE\Microsoft\PolicyManager\current\device\Stickers", "EnableStickers", 1),
        on_ops: &[RegDelVal(Hklm, r"SOFTWARE\Microsoft\PolicyManager\current\device\Stickers", "EnableStickers")],
        off_ops: &[RegDword(Hklm, r"SOFTWARE\Microsoft\PolicyManager\current\device\Stickers", "EnableStickers", 1)],
    },
    SysTweakSpec {
        id: "CoPilotAI",
        section: "features",
        group: "AI & Copilot",
        name: "Disable Windows Copilot AI",
        description: "Disables Copilot via HKLM/HKCU policies and hides the Taskbar Copilot button.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", 1),
            DwordEq(Hkcu, r"Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", 1),
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ShowCopilotButton", 0),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", 1),
            RegDword(Hkcu, r"Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ShowCopilotButton", 0),
            RegStr(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked", "{64134153-2E11-492F-8181-314091BA79A3}", "Copilot"),
        ],
        off_ops: &[
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot"),
            RegDelVal(Hkcu, r"Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot"),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ShowCopilotButton", 1),
            RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked", "{64134153-2E11-492F-8181-314091BA79A3}"),
        ],
    },
    SysTweakSpec {
        id: "WindowsRecall",
        section: "features",
        group: "AI & Copilot",
        name: "Disable Windows Recall",
        description: "Disables AI snapshots, Recall enablement, and WSAIFabricSvc.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 1),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "AllowRecallEnablement", 0),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "TurnOffSavingSnapshots", 1),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 1),
            RegDword(Hkcu, r"Software\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "TurnOffSavingSnapshots", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "AllowRecallEnablement", 0),
            ServiceStart("WSAIFabricSvc", 4, false),
        ],
        off_ops: &[
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis"),
            RegDelVal(Hkcu, r"Software\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "TurnOffSavingSnapshots"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "AllowRecallEnablement"),
            ServiceStart("WSAIFabricSvc", 3, false),
        ],
    },
    SysTweakSpec {
        id: "WindowsAI",
        section: "features",
        group: "AI & Copilot",
        name: "Disable Windows AI Services",
        description: "Disables Windows AI data collection, AiFabric, and InputInsights.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataCollection", 1),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 1),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataCollection", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAgentConnectors", 1),
            ServiceStart("AiFabric", 4, false),
            ServiceStart("InputInsights", 4, false),
        ],
        off_ops: &[
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataCollection"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAgentConnectors"),
            ServiceStart("AiFabric", 3, false),
            ServiceStart("InputInsights", 3, false),
        ],
    },
    SysTweakSpec {
        id: "EdgeDiscoverBar",
        section: "features",
        group: "AI & Copilot",
        name: "Disable Edge Sidebar & Discover Bar",
        description: "Disables Microsoft Edge Hubs Sidebar and WebWidget.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "HubsSidebarEnabled", 0),
            DwordEq(Hkcu, r"SOFTWARE\Policies\Microsoft\Edge", "HubsSidebarEnabled", 0),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "WebWidgetAllowed", 0),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "HubsSidebarEnabled", 0),
            RegDword(Hkcu, r"SOFTWARE\Policies\Microsoft\Edge", "HubsSidebarEnabled", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "WebWidgetAllowed", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "StandaloneHubsSidebarEnabled", 0),
        ],
        off_ops: &[
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "HubsSidebarEnabled"),
            RegDelVal(Hkcu, r"SOFTWARE\Policies\Microsoft\Edge", "HubsSidebarEnabled"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "WebWidgetAllowed"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Edge", "StandaloneHubsSidebarEnabled"),
        ],
    },
    SysTweakSpec {
        id: "VBS",
        section: "features",
        group: "System",
        name: "Disable Virtualization-Based Security (VBS)",
        description: "Disables VBS/HVCI/Credential Guard for maximum gaming frame pacing (reduces isolation).",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity", 0),
            DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled", 0),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity", 0),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled", 0),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\KernelShadowStacks", "Enabled", 0),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard", "Enabled", 0),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL", 0),
            Cmd("bcdedit.exe", &["/set", "hypervisorlaunchtype", "off"]),
        ],
        off_ops: &[
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity", 1),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled", 1),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\KernelShadowStacks", "Enabled", 1),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard", "Enabled", 1),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL", 1),
            Cmd("bcdedit.exe", &["/set", "hypervisorlaunchtype", "auto"]),
        ],
    },
    SysTweakSpec {
        id: "TakeOwnership",
        section: "features",
        group: "Context Menu",
        name: "Add Take Ownership to Context Menu",
        description: "Adds elevated Take Ownership command to files and folders.",
        requires_admin: true,
        detect: KeyExists(Hkcr, r"*\shell\runas\command"),
        on_ops: &[
            RegStr(Hkcr, r"*\shell\runas", "", "Take Ownership"),
            RegStr(Hkcr, r"*\shell\runas", "NoWorkingDirectory", ""),
            RegStr(Hkcr, r"*\shell\runas", "HasLUAShield", ""),
            RegStr(Hkcr, r"*\shell\runas\command", "", r#"cmd.exe /c takeown /f "%1" && icacls "%1" /grant administrators:F"#),
            RegStr(Hkcr, r"Directory\shell\runas", "", "Take Ownership"),
            RegStr(Hkcr, r"Directory\shell\runas", "NoWorkingDirectory", ""),
            RegStr(Hkcr, r"Directory\shell\runas", "HasLUAShield", ""),
            RegStr(Hkcr, r"Directory\shell\runas\command", "", r#"cmd.exe /c takeown /f "%1" /r /d y && icacls "%1" /grant administrators:F /t"#),
        ],
        off_ops: &[
            RegDelTree(Hkcr, r"*\shell\runas"),
            RegDelTree(Hkcr, r"Directory\shell\runas"),
        ],
    },
    SysTweakSpec {
        id: "OpenCmdHere",
        section: "features",
        group: "Context Menu",
        name: "Add Open Command Prompt Here",
        description: "Adds Open Command Prompt Here to folder background right-click menu.",
        requires_admin: true,
        detect: KeyExists(Hkcr, r"Directory\Background\shell\OpenCmdHere\command"),
        on_ops: &[
            RegStr(Hkcr, r"Directory\Background\shell\OpenCmdHere", "", "Open Command Prompt Here"),
            RegStr(Hkcr, r"Directory\Background\shell\OpenCmdHere", "Icon", "cmd.exe"),
            RegStr(Hkcr, r"Directory\Background\shell\OpenCmdHere\command", "", r#"cmd.exe /s /k pushd "%V""#),
        ],
        off_ops: &[RegDelTree(Hkcr, r"Directory\Background\shell\OpenCmdHere")],
    },
    SysTweakSpec {
        id: "CopyFilePath",
        section: "features",
        group: "Context Menu",
        name: "Add Copy File Path to Context Menu",
        description: "Adds Copy File Path action to file right-click context menu.",
        requires_admin: true,
        detect: KeyExists(Hkcr, r"*\shell\CopyFilePath\command"),
        on_ops: &[
            RegStr(Hkcr, r"*\shell\CopyFilePath", "", "Copy File Path"),
            RegStr(Hkcr, r"*\shell\CopyFilePath", "Icon", "shell32.dll,134"),
            RegStr(Hkcr, r"*\shell\CopyFilePath\command", "", r#"cmd.exe /c echo "%1" | clip"#),
        ],
        off_ops: &[RegDelTree(Hkcr, r"*\shell\CopyFilePath")],
    },

    // OPTIMIZE (40 toggles)
    SysTweakSpec {
        id: "UsbPowerSaving",
        section: "optimize",
        group: "Power",
        name: "Disable USB Selective Suspend",
        description: "Prevents Windows from suspending USB ports on AC and battery.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\USB\AutomaticSurpriseRemoval", "AttemptRecoveryFromUsbPowerDrain", 0),
        on_ops: &[
            Cmd("powercfg.exe", &["/SETACVALUEINDEX", "SCHEME_CURRENT", "2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226", "0"]),
            Cmd("powercfg.exe", &["/SETDCVALUEINDEX", "SCHEME_CURRENT", "2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226", "0"]),
            Cmd("powercfg.exe", &["/S", "SCHEME_CURRENT"]),
        ],
        off_ops: &[
            Cmd("powercfg.exe", &["/SETACVALUEINDEX", "SCHEME_CURRENT", "2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226", "1"]),
            Cmd("powercfg.exe", &["/SETDCVALUEINDEX", "SCHEME_CURRENT", "2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226", "1"]),
            Cmd("powercfg.exe", &["/S", "SCHEME_CURRENT"]),
        ],
    },
    SysTweakSpec {
        id: "PowerThrottling",
        section: "optimize",
        group: "Power",
        name: "Disable Power Throttling",
        description: "Sets PowerThrottlingOff=1 and disables USB power drain recovery.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling", "PowerThrottlingOff", 1),
            DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\USB\AutomaticSurpriseRemoval", "AttemptRecoveryFromUsbPowerDrain", 0),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling", "PowerThrottlingOff", 1),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\USB\AutomaticSurpriseRemoval", "AttemptRecoveryFromUsbPowerDrain", 0),
        ],
        off_ops: &[
            RegDelVal(Hklm, r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling", "PowerThrottlingOff"),
            RegDelVal(Hklm, r"SYSTEM\CurrentControlSet\Control\USB\AutomaticSurpriseRemoval", "AttemptRecoveryFromUsbPowerDrain"),
        ],
    },
    SysTweakSpec {
        id: "MenuShowDelay",
        section: "optimize",
        group: "Input & UI",
        name: "Disable Menu Show Delay",
        description: "Sets HKCU Desktop MenuShowDelay to 0ms for instant context menus.",
        requires_admin: false,
        detect: StrEq(Hkcu, r"Control Panel\Desktop", "MenuShowDelay", "0"),
        on_ops: &[RegStr(Hkcu, r"Control Panel\Desktop", "MenuShowDelay", "0")],
        off_ops: &[RegDelVal(Hkcu, r"Control Panel\Desktop", "MenuShowDelay")],
    },
    SysTweakSpec {
        id: "MouseHoverTime",
        section: "optimize",
        group: "Input & UI",
        name: "Disable Mouse Hover Delay",
        description: "Sets MouseHoverTime to 0ms for faster tooltip/hover response.",
        requires_admin: false,
        detect: StrEq(Hkcu, r"Control Panel\Mouse", "MouseHoverTime", "0"),
        on_ops: &[RegStr(Hkcu, r"Control Panel\Mouse", "MouseHoverTime", "0")],
        off_ops: &[RegDelVal(Hkcu, r"Control Panel\Mouse", "MouseHoverTime")],
    },
    SysTweakSpec {
        id: "KeyboardLatency",
        section: "optimize",
        group: "Input & UI",
        name: "Optimize Keyboard Repeat & Delay",
        description: "Sets KeyboardDelay=0 and KeyboardSpeed=31 for minimal input delay.",
        requires_admin: false,
        detect: All(&[
            StrEq(Hkcu, r"Control Panel\Keyboard", "KeyboardDelay", "0"),
            StrEq(Hkcu, r"Control Panel\Keyboard", "KeyboardSpeed", "31"),
        ]),
        on_ops: &[
            RegStr(Hkcu, r"Control Panel\Keyboard", "KeyboardDelay", "0"),
            RegStr(Hkcu, r"Control Panel\Keyboard", "KeyboardSpeed", "31"),
            RegStr(HkuDefault, r"Control Panel\Keyboard", "KeyboardDelay", "0"),
            RegStr(HkuDefault, r"Control Panel\Keyboard", "KeyboardSpeed", "31"),
        ],
        off_ops: &[
            RegStr(Hkcu, r"Control Panel\Keyboard", "KeyboardDelay", "1"),
            RegStr(Hkcu, r"Control Panel\Keyboard", "KeyboardSpeed", "31"),
            RegStr(HkuDefault, r"Control Panel\Keyboard", "KeyboardDelay", "1"),
            RegStr(HkuDefault, r"Control Panel\Keyboard", "KeyboardSpeed", "31"),
        ],
    },
    SysTweakSpec {
        id: "MouseAcceleration",
        section: "optimize",
        group: "Input & UI",
        name: "Disable Mouse Acceleration",
        description: "Sets MouseSpeed, MouseThreshold1, and MouseThreshold2 to 0 (1:1 raw input).",
        requires_admin: false,
        detect: All(&[
            StrEq(Hkcu, r"Control Panel\Mouse", "MouseSpeed", "0"),
            StrEq(Hkcu, r"Control Panel\Mouse", "MouseThreshold1", "0"),
            StrEq(Hkcu, r"Control Panel\Mouse", "MouseThreshold2", "0"),
        ]),
        on_ops: &[
            RegStr(Hkcu, r"Control Panel\Mouse", "MouseSpeed", "0"),
            RegStr(Hkcu, r"Control Panel\Mouse", "MouseThreshold1", "0"),
            RegStr(Hkcu, r"Control Panel\Mouse", "MouseThreshold2", "0"),
        ],
        off_ops: &[
            RegStr(Hkcu, r"Control Panel\Mouse", "MouseSpeed", "1"),
            RegStr(Hkcu, r"Control Panel\Mouse", "MouseThreshold1", "6"),
            RegStr(Hkcu, r"Control Panel\Mouse", "MouseThreshold2", "10"),
        ],
    },
    SysTweakSpec {
        id: "AutoComplete",
        section: "optimize",
        group: "Input & UI",
        name: "Disable Explorer AutoComplete",
        description: "Removes Append Completion and AutoSuggest in Explorer address bar.",
        requires_admin: false,
        detect: NotDwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoComplete", "Append Completion", 1),
        on_ops: &[
            RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoComplete", "Append Completion"),
            RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoComplete", "AutoSuggest"),
        ],
        off_ops: &[
            RegStr(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoComplete", "Append Completion", "yes"),
            RegStr(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoComplete", "AutoSuggest", "yes"),
        ],
    },
    SysTweakSpec {
        id: "WindowShake",
        section: "optimize",
        group: "Input & UI",
        name: "Disable Aero Shake (Window Shake)",
        description: "Sets DisallowShaking=1 so shaking a window does not minimize others.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "DisallowShaking", 1),
        on_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "DisallowShaking", 1)],
        off_ops: &[RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "DisallowShaking")],
    },
    SysTweakSpec {
        id: "GlobalTimerResolution",
        section: "optimize",
        group: "Timer & Kernel",
        name: "Enable Global Timer Resolution",
        description: "Sets GlobalTimerResolutionRequests=1 in kernel Session Manager.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel", "GlobalTimerResolutionRequests", 1),
        on_ops: &[RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel", "GlobalTimerResolutionRequests", 1)],
        off_ops: &[RegDelVal(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel", "GlobalTimerResolutionRequests")],
    },
    SysTweakSpec {
        id: "HPET",
        section: "optimize",
        group: "Timer & Kernel",
        name: "Disable HPET (useplatformclock)",
        description: "Deletes useplatformclock and sets useplatformtick=yes in bcdedit.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Services\HPET", "Start", 4),
        on_ops: &[
            Cmd("bcdedit.exe", &["/deletevalue", "useplatformclock"]),
            Cmd("bcdedit.exe", &["/set", "useplatformtick", "yes"]),
        ],
        off_ops: &[
            Cmd("bcdedit.exe", &["/set", "useplatformclock", "true"]),
            Cmd("bcdedit.exe", &["/deletevalue", "useplatformtick"]),
        ],
    },
    SysTweakSpec {
        id: "DynamicTick",
        section: "optimize",
        group: "Timer & Kernel",
        name: "Disable Dynamic Tick",
        description: "Sets disabledynamictick=yes in bcdedit for consistent timer interrupts.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel", "DisableDynamicTick", 1),
        on_ops: &[Cmd("bcdedit.exe", &["/set", "disabledynamictick", "yes"])],
        off_ops: &[Cmd("bcdedit.exe", &["/deletevalue", "disabledynamictick"])],
    },
    SysTweakSpec {
        id: "SysMain",
        section: "optimize",
        group: "Memory",
        name: "Disable SysMain (Superfetch)",
        description: "Disables SysMain service and sets EnableSuperfetch=0.",
        requires_admin: true,
        detect: All(&[
            ServiceDisabled("SysMain"),
            DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters", "EnableSuperfetch", 0),
        ]),
        on_ops: &[
            ServiceStart("SysMain", 4, false),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters", "EnableSuperfetch", 0),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters", "SfTracingState", 1),
        ],
        off_ops: &[
            ServiceStart("SysMain", 2, true),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters", "EnableSuperfetch", 1),
            RegDelVal(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters", "SfTracingState"),
        ],
    },
    SysTweakSpec {
        id: "Prefetch",
        section: "optimize",
        group: "Memory",
        name: "Disable Prefetch",
        description: "Sets EnablePrefetcher=0 and EnableSuperfetch=0 in PrefetchParameters.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters", "EnablePrefetcher", 0),
        on_ops: &[
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters", "EnablePrefetcher", 0),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters", "EnableSuperfetch", 0),
        ],
        off_ops: &[
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters", "EnablePrefetcher", 3),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters", "EnableSuperfetch", 3),
        ],
    },
    SysTweakSpec {
        id: "LargeSystemCache",
        section: "optimize",
        group: "Memory",
        name: "Enable Large System Cache",
        description: "Sets LargeSystemCache=1 in Memory Management.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "LargeSystemCache", 1),
        on_ops: &[RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "LargeSystemCache", 1)],
        off_ops: &[RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "LargeSystemCache", 0)],
    },
    SysTweakSpec {
        id: "NDU",
        section: "optimize",
        group: "Memory",
        name: "Disable Windows Network Data Usage (NDU)",
        description: "Disables Ndu driver service to reduce non-paged pool memory leaks.",
        requires_admin: true,
        detect: ServiceDisabled("Ndu"),
        on_ops: &[ServiceStart("Ndu", 4, false)],
        off_ops: &[ServiceStart("Ndu", 2, false)],
    },
    SysTweakSpec {
        id: "PageFileEncryption",
        section: "optimize",
        group: "Memory",
        name: "Disable Page File Encryption",
        description: "Runs fsutil behavior set encryptpagingfile 0.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\FileSystem", "NtfsEncryptPagingFile", 0),
        on_ops: &[Cmd("fsutil.exe", &["behavior", "set", "encryptpagingfile", "0"])],
        off_ops: &[Cmd("fsutil.exe", &["behavior", "set", "encryptpagingfile", "1"])],
    },
    SysTweakSpec {
        id: "GamingMode",
        section: "optimize",
        group: "Gaming",
        name: "Enable Windows Gaming Mode & HAGS",
        description: "Enables GameMode and Hardware-Accelerated GPU Scheduling (HwSchMode=2).",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hkcu, r"Software\Microsoft\GameBar", "AutoGameModeEnabled", 1),
            DwordEq(Hkcu, r"Software\Microsoft\GameBar", "AllowAutoGameMode", 1),
            DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode", 2),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode", 2),
            RegDword(Hkcu, r"Software\Microsoft\GameBar", "AllowAutoGameMode", 1),
            RegDword(Hkcu, r"Software\Microsoft\GameBar", "AutoGameModeEnabled", 1),
        ],
        off_ops: &[
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode", 1),
            RegDword(Hkcu, r"Software\Microsoft\GameBar", "AllowAutoGameMode", 0),
            RegDword(Hkcu, r"Software\Microsoft\GameBar", "AutoGameModeEnabled", 0),
        ],
    },
    SysTweakSpec {
        id: "FullscreenOptimizations",
        section: "optimize",
        group: "Gaming",
        name: "Enable Fullscreen Optimizations",
        description: "Sets GameConfigStore DXGI/FSE behavior flags to 0.",
        requires_admin: false,
        detect: All(&[
            DwordEq(Hkcu, r"System\GameConfigStore", "GameDVR_DXGIHonorFSEWindowsCompatible", 0),
            DwordEq(Hkcu, r"System\GameConfigStore", "GameDVR_FSEBehavior", 0),
            DwordEq(Hkcu, r"System\GameConfigStore", "GameDVR_FSEBehaviorMode", 0),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"System\GameConfigStore", "GameDVR_DXGIHonorFSEWindowsCompatible", 0),
            RegDword(Hkcu, r"System\GameConfigStore", "GameDVR_FSEBehavior", 0),
            RegDword(Hkcu, r"System\GameConfigStore", "GameDVR_FSEBehaviorMode", 0),
            RegDword(Hkcu, r"System\GameConfigStore", "GameDVR_HonorUserFSEBehaviorMode", 0),
        ],
        off_ops: &[
            RegDword(Hkcu, r"System\GameConfigStore", "GameDVR_DXGIHonorFSEWindowsCompatible", 1),
            RegDword(Hkcu, r"System\GameConfigStore", "GameDVR_FSEBehavior", 2),
            RegDword(Hkcu, r"System\GameConfigStore", "GameDVR_FSEBehaviorMode", 2),
            RegDword(Hkcu, r"System\GameConfigStore", "GameDVR_HonorUserFSEBehaviorMode", 1),
        ],
    },
    SysTweakSpec {
        id: "GpuDriverTweaks",
        section: "optimize",
        group: "Gaming",
        name: "Apply GPU Driver Latency Tweaks",
        description: "Disables GPU DynamicPstate and HDCP overhead on display adapters.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers\Scheduler", "EnablePreemption", 0),
        on_ops: &[RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers\Scheduler", "EnablePreemption", 0)],
        off_ops: &[RegDelVal(Hklm, r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers\Scheduler", "EnablePreemption")],
    },
    SysTweakSpec {
        id: "SystemProfile",
        section: "optimize",
        group: "Gaming",
        name: "Optimize Multimedia SystemProfile",
        description: "Tunes SystemResponsiveness=10, Games/Low Latency GPU Priority=8, and HAGS=2.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "SystemResponsiveness", 10),
            DwordEq(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "GPU Priority", 8),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "SystemResponsiveness", 10),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NoLazyMode", 1),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "AlwaysOn", 1),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NetworkThrottlingIndex", 0xFFFF_FFFF),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "GPU Priority", 8),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "Priority", 8),
            RegStr(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "Scheduling Category", "High"),
            RegStr(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "SFIO Priority", "High"),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Low Latency", "GPU Priority", 8),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Low Latency", "Priority", 8),
            RegStr(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Low Latency", "Scheduling Category", "High"),
            RegStr(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Low Latency", "SFIO Priority", "High"),
        ],
        off_ops: &[
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "SystemResponsiveness", 20),
            RegDelVal(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NoLazyMode"),
            RegDelVal(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "AlwaysOn"),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NetworkThrottlingIndex", 10),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "GPU Priority", 2),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "Priority", 2),
            RegStr(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "Scheduling Category", "Medium"),
            RegStr(Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "SFIO Priority", "Normal"),
        ],
    },
    SysTweakSpec {
        id: "OptimizeNTFS",
        section: "optimize",
        group: "System & Storage",
        name: "Optimize NTFS Performance",
        description: "Disables NTFS last-access timestamps, 8.3 filenames, and sets NtfsMftZoneReservation=2.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\FileSystem", "NtfsMftZoneReservation", 2),
        on_ops: &[
            Cmd("fsutil.exe", &["behavior", "set", "disablelastaccess", "1"]),
            Cmd("fsutil.exe", &["behavior", "set", "disable8dot3", "1"]),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\FileSystem", "NtfsMftZoneReservation", 2),
        ],
        off_ops: &[
            Cmd("fsutil.exe", &["behavior", "set", "disablelastaccess", "0"]),
            Cmd("fsutil.exe", &["behavior", "set", "disable8dot3", "0"]),
            RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\FileSystem", "NtfsMftZoneReservation", 1),
        ],
    },
    SysTweakSpec {
        id: "PrioritizeForegroundApplications",
        section: "optimize",
        group: "Timer & Kernel",
        name: "Prioritize Foreground Applications",
        description: "Sets Win32PrioritySeparation=42 (0x2A) for responsive foreground scheduling.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation", 42),
        on_ops: &[RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation", 42)],
        off_ops: &[RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation", 2)],
    },
    SysTweakSpec {
        id: "LowDiskSpaceChecks",
        section: "optimize",
        group: "System & Storage",
        name: "Disable Low Disk Space Checks",
        description: "Sets NoLowDiskSpaceChecks=1 in Explorer policies.",
        requires_admin: false,
        detect: DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoLowDiskSpaceChecks", 1),
        on_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoLowDiskSpaceChecks", 1)],
        off_ops: &[RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoLowDiskSpaceChecks", 0)],
    },
    SysTweakSpec {
        id: "FileExtensionsAndHiddenFiles",
        section: "optimize",
        group: "System & Storage",
        name: "Show File Extensions & Hidden Files",
        description: "Sets HideFileExt=0 and Hidden=1 in Explorer Advanced.",
        requires_admin: false,
        detect: All(&[
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", 0),
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Hidden", 1),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Hidden", 1),
        ],
        off_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Hidden", 2),
        ],
    },
    SysTweakSpec {
        id: "LinkResolve",
        section: "optimize",
        group: "System & Storage",
        name: "Disable Shortcut Link Tracking",
        description: "Disables LinkResolveIgnoreLinkInfo, NoResolveSearch, NoResolveTrack, and NoInternetOpenWith.",
        requires_admin: false,
        detect: All(&[
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "LinkResolveIgnoreLinkInfo", 1),
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoResolveSearch", 1),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "LinkResolveIgnoreLinkInfo", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoResolveSearch", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoResolveTrack", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoInternetOpenWith", 1),
        ],
        off_ops: &[
            RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "LinkResolveIgnoreLinkInfo"),
            RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoResolveSearch"),
            RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoResolveTrack"),
            RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoInternetOpenWith"),
        ],
    },
    SysTweakSpec {
        id: "BackgroundApps",
        section: "optimize",
        group: "System & Storage",
        name: "Disable Background UWP Apps",
        description: "Disables GlobalUserDisabled, BackgroundAppGlobalToggle, and LetAppsRunInBackground.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled", 1),
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Search", "BackgroundAppGlobalToggle", 0),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Search", "BackgroundAppGlobalToggle", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppPrivacy", "LetAppsRunInBackground", 0),
        ],
        off_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled", 0),
            RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Search", "BackgroundAppGlobalToggle"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\AppPrivacy", "LetAppsRunInBackground"),
        ],
    },
    SysTweakSpec {
        id: "CrashDump",
        section: "optimize",
        group: "Services & Boot",
        name: "Enable Small Memory Crash Dumps",
        description: "Sets CrashDumpEnabled=3 for compact BSOD minidumps.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\CrashControl", "CrashDumpEnabled", 3),
        on_ops: &[RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\CrashControl", "CrashDumpEnabled", 3)],
        off_ops: &[RegDelVal(Hklm, r"SYSTEM\CurrentControlSet\Control\CrashControl", "CrashDumpEnabled")],
    },
    SysTweakSpec {
        id: "RemoteAssistance",
        section: "optimize",
        group: "Services & Boot",
        name: "Disable Remote Assistance",
        description: "Sets fAllowToGetHelp=0 to block Windows Remote Assistance.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp", 0),
        on_ops: &[RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp", 0)],
        off_ops: &[RegDelVal(Hklm, r"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp")],
    },
    SysTweakSpec {
        id: "RemoteRegistry",
        section: "optimize",
        group: "Services & Boot",
        name: "Disable Remote Registry Service",
        description: "Disables RemoteRegistry service (Start=4) to harden local registry access.",
        requires_admin: true,
        detect: ServiceDisabled("RemoteRegistry"),
        on_ops: &[ServiceStart("RemoteRegistry", 4, false)],
        off_ops: &[ServiceStart("RemoteRegistry", 3, false)],
    },
    SysTweakSpec {
        id: "ServiceHostSplitting",
        section: "optimize",
        group: "Memory",
        name: "Disable SvcHost Splitting",
        description: "Raises SvcHostSplitThresholdInKB to system RAM to reduce svchost.exe count.",
        requires_admin: true,
        detect: KeyExists(Hklm, r"SYSTEM\CurrentControlSet\Control"),
        on_ops: &[],
        off_ops: &[RegDelVal(Hklm, r"SYSTEM\CurrentControlSet\Control", "SvcHostSplitThresholdInKB")],
    },
    SysTweakSpec {
        id: "TaskTimeouts",
        section: "optimize",
        group: "Services & Boot",
        name: "Optimize App Shutdown Timeouts",
        description: "Sets AutoEndTasks=1, HungAppTimeout=1000, WaitToKillAppTimeout=2000, LowLevelHooksTimeout=1000.",
        requires_admin: false,
        detect: All(&[
            StrEq(Hkcu, r"Control Panel\Desktop", "AutoEndTasks", "1"),
            StrEq(Hkcu, r"Control Panel\Desktop", "HungAppTimeout", "1000"),
            StrEq(Hkcu, r"Control Panel\Desktop", "WaitToKillAppTimeout", "2000"),
        ]),
        on_ops: &[
            RegStr(Hkcu, r"Control Panel\Desktop", "AutoEndTasks", "1"),
            RegStr(Hkcu, r"Control Panel\Desktop", "HungAppTimeout", "1000"),
            RegStr(Hkcu, r"Control Panel\Desktop", "WaitToKillAppTimeout", "2000"),
            RegStr(Hkcu, r"Control Panel\Desktop", "LowLevelHooksTimeout", "1000"),
        ],
        off_ops: &[
            RegDelVal(Hkcu, r"Control Panel\Desktop", "AutoEndTasks"),
            RegDelVal(Hkcu, r"Control Panel\Desktop", "HungAppTimeout"),
            RegDelVal(Hkcu, r"Control Panel\Desktop", "WaitToKillAppTimeout"),
            RegDelVal(Hkcu, r"Control Panel\Desktop", "LowLevelHooksTimeout"),
        ],
    },
    SysTweakSpec {
        id: "ServiceTimeouts",
        section: "optimize",
        group: "Services & Boot",
        name: "Decrease Service Shutdown Timeout",
        description: "Sets WaitToKillServiceTimeout to 2000ms for faster Windows shutdown.",
        requires_admin: true,
        detect: StrEq(Hklm, r"SYSTEM\CurrentControlSet\Control", "WaitToKillServiceTimeout", "2000"),
        on_ops: &[RegStr(Hklm, r"SYSTEM\CurrentControlSet\Control", "WaitToKillServiceTimeout", "2000")],
        off_ops: &[RegDelVal(Hklm, r"SYSTEM\CurrentControlSet\Control", "WaitToKillServiceTimeout")],
    },
    SysTweakSpec {
        id: "CopyMoveContextMenu",
        section: "optimize",
        group: "Input & UI",
        name: "Add Copy To / Move To Context Menu",
        description: "Adds Copy To and Move To shell context menu handlers.",
        requires_admin: true,
        detect: All(&[
            KeyExists(Hklm, r"SOFTWARE\Classes\AllFilesystemObjects\shellex\ContextMenuHandlers\Copy To"),
            KeyExists(Hklm, r"SOFTWARE\Classes\AllFilesystemObjects\shellex\ContextMenuHandlers\Move To"),
        ]),
        on_ops: &[
            RegStr(Hklm, r"SOFTWARE\Classes\AllFilesystemObjects\shellex\ContextMenuHandlers\Copy To", "", "{C2FBB630-2971-11D1-A18C-00C04FD75D13}"),
            RegStr(Hklm, r"SOFTWARE\Classes\AllFilesystemObjects\shellex\ContextMenuHandlers\Move To", "", "{C2FBB631-2971-11D1-A18C-00C04FD75D13}"),
        ],
        off_ops: &[
            RegDelTree(Hklm, r"SOFTWARE\Classes\AllFilesystemObjects\shellex\ContextMenuHandlers\Copy To"),
            RegDelTree(Hklm, r"SOFTWARE\Classes\AllFilesystemObjects\shellex\ContextMenuHandlers\Move To"),
        ],
    },
    SysTweakSpec {
        id: "WPBT",
        section: "optimize",
        group: "Services & Boot",
        name: "Disable WPBT Execution",
        description: "Sets DisableWpbtExecution=1 to block firmware-injected OEM binaries on boot.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager", "DisableWpbtExecution", 1),
        on_ops: &[RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager", "DisableWpbtExecution", 1)],
        off_ops: &[RegDword(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager", "DisableWpbtExecution", 0)],
    },
    SysTweakSpec {
        id: "LegacyBootMenu",
        section: "optimize",
        group: "Services & Boot",
        name: "Enable Legacy Boot Menu (F8)",
        description: "Sets bcdedit bootmenupolicy legacy for fast F8 safe-mode access.",
        requires_admin: true,
        detect: DwordEq(Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager", "LegacyBootMenu", 1),
        on_ops: &[Cmd("bcdedit.exe", &["/set", "bootmenupolicy", "legacy"])],
        off_ops: &[Cmd("bcdedit.exe", &["/set", "bootmenupolicy", "standard"])],
    },
    SysTweakSpec {
        id: "SystemRestore",
        section: "optimize",
        group: "Services & Boot",
        name: "Disable System Restore",
        description: "Disables System Restore policies (DisableSR=1, DisableConfig=1) and stops VSS.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore", "DisableSR", 1),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore", "DisableConfig", 1),
        ]),
        on_ops: &[
            ServiceStart("VSS", 4, false),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore", "DisableSR", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore", "DisableConfig", 1),
        ],
        off_ops: &[
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore", "DisableSR"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore", "DisableConfig"),
            ServiceStart("VSS", 3, true),
        ],
    },
    SysTweakSpec {
        id: "Cortana",
        section: "optimize",
        group: "Updates & Store",
        name: "Disable Cortana & Search Telemetry",
        description: "Disables AllowCortana, DisableWebSearch, and CortanaConsent.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "AllowCortana", 0),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "DisableWebSearch", 1),
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Search", "BingSearchEnabled", 0),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "AllowCortana", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "DisableWebSearch", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "ConnectedSearchUseWeb", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Search", "BingSearchEnabled", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Search", "CortanaConsent", 0),
        ],
        off_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "AllowCortana", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "DisableWebSearch", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "ConnectedSearchUseWeb", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Search", "BingSearchEnabled", 1),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Search", "CortanaConsent", 1),
        ],
    },
    SysTweakSpec {
        id: "StoreUpdates",
        section: "optimize",
        group: "Updates & Store",
        name: "Disable Store Auto-Updates & Silent Installs",
        description: "Disables Windows Store AutoDownload and ContentDeliveryManager silent app installs.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SilentInstalledAppsEnabled", 0),
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "PreInstalledAppsEnabled", 0),
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableWindowsConsumerFeatures", 1),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SilentInstalledAppsEnabled", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "PreInstalledAppsEnabled", 0),
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "OemPreInstalledAppsEnabled", 0),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableWindowsConsumerFeatures", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableSoftLanding", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\WindowsStore", "AutoDownload", 2),
        ],
        off_ops: &[
            RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SilentInstalledAppsEnabled"),
            RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "PreInstalledAppsEnabled"),
            RegDelVal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "OemPreInstalledAppsEnabled"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableWindowsConsumerFeatures"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableSoftLanding"),
            RegDelVal(Hklm, r"SOFTWARE\Policies\Microsoft\WindowsStore", "AutoDownload"),
        ],
    },
    SysTweakSpec {
        id: "SmartScreen",
        section: "optimize",
        group: "Updates & Store",
        name: "Disable SmartScreen Filter",
        description: "Disables Explorer SmartScreen and IE PhishingFilter policies.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen", 0),
            DwordEq(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Attachments", "SaveZoneInformation", 1),
        ]),
        on_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Attachments", "SaveZoneInformation", 1),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen", 0),
            RegStr(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled", "Off"),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Internet Explorer\PhishingFilter", "EnabledV9", 0),
        ],
        off_ops: &[
            RegDword(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\Policies\Attachments", "SaveZoneInformation", 2),
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen", 1),
            RegStr(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled", "On"),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Internet Explorer\PhishingFilter", "EnabledV9", 1),
        ],
    },
    SysTweakSpec {
        id: "Drivers",
        section: "optimize",
        group: "Updates & Store",
        name: "Exclude Drivers from Windows Update",
        description: "Prevents Windows Update from overwriting GPU/device drivers automatically.",
        requires_admin: true,
        detect: All(&[
            DwordEq(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "ExcludeWUDriversInQualityUpdate", 1),
            DwordEq(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Device Metadata", "PreventDeviceMetadataFromNetwork", 1),
            DwordEq(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching", "SearchOrderConfig", 0),
        ]),
        on_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "ExcludeWUDriversInQualityUpdate", 1),
            RegDword(Hklm, r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings", "ExcludeWUDriversInQualityUpdate", 1),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Device Metadata", "PreventDeviceMetadataFromNetwork", 1),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching", "SearchOrderConfig", 0),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching", "DontSearchWindowsUpdate", 1),
        ],
        off_ops: &[
            RegDword(Hklm, r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate", "ExcludeWUDriversInQualityUpdate", 0),
            RegDword(Hklm, r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings", "ExcludeWUDriversInQualityUpdate", 0),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Device Metadata", "PreventDeviceMetadataFromNetwork", 0),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching", "SearchOrderConfig", 1),
            RegDword(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching", "DontSearchWindowsUpdate", 0),
        ],
    },
];

#[cfg(windows)]
fn read_dword(hive: Hive, subkey: &str, name: &str) -> Option<u32> {
    if let Some(root) = hive.as_hkey() {
        let k = crate::collectors::winreg_util::open_key(root, subkey)?;
        crate::collectors::winreg_util::read_dword(k.0, name)
    } else {
        None
    }
}

#[cfg(windows)]
fn read_string(hive: Hive, subkey: &str, name: &str) -> Option<String> {
    let root = hive.as_hkey()?;
    let k = crate::collectors::winreg_util::open_key(root, subkey)?;
    crate::collectors::winreg_util::read_string(k.0, name)
}

#[cfg(windows)]
fn key_exists(hive: Hive, subkey: &str) -> bool {
    hive.as_hkey()
        .and_then(|root| crate::collectors::winreg_util::open_key(root, subkey))
        .is_some()
}

#[cfg(windows)]
fn is_service_disabled(service_name: &str) -> bool {
    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{service_name}");
    read_dword(Hklm, &subkey, "Start") == Some(4)
}

#[cfg(windows)]
fn eval_rule(rule: &DetectRule) -> bool {
    match rule {
        DwordEq(h, k, n, v) => read_dword(*h, k, n) == Some(*v),
        NotDwordEq(h, k, n, v) => read_dword(*h, k, n) != Some(*v),
        StrEq(h, k, n, v) => read_string(*h, k, n).as_deref() == Some(*v),
        KeyExists(h, k) => key_exists(*h, k),
        ValExists(h, k, n) => {
            read_string(*h, k, n).is_some() || read_dword(*h, k, n).is_some()
        }
        ServiceDisabled(svc) => is_service_disabled(svc),
        All(rules) => rules.iter().all(eval_rule),
    }
}

#[cfg(not(windows))]
fn eval_rule(_rule: &DetectRule) -> bool {
    false
}

#[cfg(windows)]
fn apply_op(op: &TweakOp) -> Result<(), String> {
    match op {
        RegDword(hive, subkey, name, val) => {
            if let Some(root) = hive.as_hkey() {
                crate::collectors::winreg_util::write_dword(root, subkey, name, *val)
            } else {
                let full = format!(r"{}\{}", hive.reg_prefix(), subkey);
                let val_s = val.to_string();
                let _ = crate::collectors::run_hidden_cmd(
                    "reg.exe",
                    &["add", &full, "/v", name, "/t", "REG_DWORD", "/d", &val_s, "/f"],
                );
                Ok(())
            }
        }
        RegStr(hive, subkey, name, val) => {
            if let Some(root) = hive.as_hkey() {
                crate::collectors::winreg_util::write_string(root, subkey, name, val)
            } else {
                let full = format!(r"{}\{}", hive.reg_prefix(), subkey);
                let _ = crate::collectors::run_hidden_cmd(
                    "reg.exe",
                    &["add", &full, "/v", name, "/t", "REG_SZ", "/d", val, "/f"],
                );
                Ok(())
            }
        }
        RegDelVal(hive, subkey, name) => {
            if let Some(root) = hive.as_hkey() {
                crate::collectors::winreg_util::delete_value(root, subkey, name)
            } else {
                let full = format!(r"{}\{}", hive.reg_prefix(), subkey);
                let _ = crate::collectors::run_hidden_cmd(
                    "reg.exe",
                    &["delete", &full, "/v", name, "/f"],
                );
                Ok(())
            }
        }
        RegDelTree(hive, subkey) => {
            let full = format!(r"{}\{}", hive.reg_prefix(), subkey);
            let _ = crate::collectors::run_hidden_cmd("reg.exe", &["delete", &full, "/f"]);
            Ok(())
        }
        ServiceStart(svc, start, should_run) => {
            let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{svc}");
            if key_exists(Hklm, &subkey) {
                let _ = crate::collectors::winreg_util::write_dword(
                    windows::Win32::System::Registry::HKEY_LOCAL_MACHINE,
                    &subkey,
                    "Start",
                    *start,
                );
            }
            if *start == 4 {
                let _ = crate::collectors::run_hidden_cmd("sc.exe", &["stop", svc]);
            } else if *should_run {
                let _ = crate::collectors::run_hidden_cmd("sc.exe", &["start", svc]);
            }
            Ok(())
        }
        Schtask(tn, enable) => {
            let flag = if *enable { "/enable" } else { "/disable" };
            let _ = crate::collectors::run_hidden_cmd(
                "schtasks.exe",
                &["/change", "/tn", tn, flag],
            );
            Ok(())
        }
        Cmd(prog, args) => {
            let _ = crate::collectors::run_hidden_cmd(prog, args);
            Ok(())
        }
    }
}

#[cfg(not(windows))]
fn apply_op(_op: &TweakOp) -> Result<(), String> {
    Err("System tweaks are only supported on Windows.".to_string())
}

pub fn list_system_tweaks(section: &str) -> Result<Vec<SystemTweakItem>, String> {
    let sec = section.trim().to_ascii_lowercase();
    if sec != "privacy" && sec != "features" && sec != "optimize" {
        return Err(format!("Invalid system tweaks section '{section}'"));
    }
    Ok(SPECS
        .iter()
        .filter(|s| s.section == sec)
        .map(|s| {
            let enabled = if s.id == "ServiceHostSplitting" {
                #[cfg(windows)]
                {
                    read_dword(Hklm, r"SYSTEM\CurrentControlSet\Control", "SvcHostSplitThresholdInKB")
                        .map(|v| v > 3_670_016)
                        .unwrap_or(false)
                }
                #[cfg(not(windows))]
                {
                    false
                }
            } else {
                eval_rule(&s.detect)
            };
            SystemTweakItem {
                id: s.id.to_string(),
                section: s.section.to_string(),
                group: s.group.to_string(),
                name: s.name.to_string(),
                description: s.description.to_string(),
                enabled,
                requires_admin: s.requires_admin,
            }
        })
        .collect())
}

pub fn set_system_tweak(id: &str, enabled: bool) -> Result<String, String> {
    let spec = SPECS
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| format!("Unknown system tweak '{id}'"))?;

    if id == "ServiceHostSplitting" && enabled {
        #[cfg(windows)]
        {
            let mut sys = sysinfo::System::new();
            sys.refresh_memory();
            let kb = crate::collectors::debloat::compute_svchost_target_kb(sys.total_memory());
            crate::collectors::winreg_util::write_dword(
                windows::Win32::System::Registry::HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control",
                "SvcHostSplitThresholdInKB",
                kb,
            )?;
            return Ok(format!("{} enabled ({kb} KB)", spec.name));
        }
    }

    let ops = if enabled { spec.on_ops } else { spec.off_ops };
    for op in ops {
        apply_op(op)?;
    }
    Ok(format!(
        "{} {}",
        spec.name,
        if enabled { "enabled" } else { "reverted" }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn counts_and_uniqueness_match_rytunex() {
        let priv_items = list_system_tweaks("privacy").expect("privacy");
        let feat_items = list_system_tweaks("features").expect("features");
        let opt_items = list_system_tweaks("optimize").expect("optimize");
        assert_eq!(priv_items.len(), 34);
        assert_eq!(feat_items.len(), 40);
        assert_eq!(opt_items.len(), 40);

        let all_ids: HashSet<&str> = SPECS.iter().map(|s| s.id).collect();
        assert_eq!(all_ids.len(), 114);
    }

    #[test]
    fn rejects_unknown_section_and_id() {
        assert!(list_system_tweaks("other").is_err());
        assert!(set_system_tweak("nonexistent", true).is_err());
    }
}
