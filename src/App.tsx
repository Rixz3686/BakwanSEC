import { Component, type ErrorInfo, type ReactNode, Suspense, lazy, useCallback, useEffect, useRef, useState, useTransition } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  Activity,
  AlertTriangle,
  Bot,
  Cog,
  FileCheck2,
  FileText,
  Flame,
  Gauge,
  Globe,
  HardDrive,
  Laptop,
  Lock,
  MemoryStick,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  Settings as SettingsIcon,
  Shield,
  ShieldCheck,
  Sliders,
  SlidersHorizontal,
  Sun,
  Terminal,
  Trash2,
  Wrench,
} from "lucide-react";
import { DetailDrawer, type FindingDetail } from "./components/DetailDrawer";
import { SystemTweaksPanel } from "./components/SystemTweaksPanel";
import { RemediationModal, type RemediationPreview } from "./components/RemediationModal";
import {
  cancelLease,
  cleanOrphanPermission,
  createOnExitLease,
  createTtlLease,
  getElevationStatus,
  getSettings,
  listActiveLeases,
  listAuditLogs,
  listIncidents,
  listPermissions,
  prefetchTabData,
  relaunchAsAdmin,
  revokePermissionNow,
  scanPermissions,
  scanSecurityPosture,
  setPermissionTrusted,
  updateSettings,
} from "./lib/tauri";
import { clearAllCache } from "./lib/cache";
import type {
  AppPermission,
  AppSettings,
  AuditLog,
  PermissionLease,
  RevokeMode,
} from "./types/permission";
import type { Incident } from "./types/security";
import { Overview } from "./pages/Overview";

const AiTools = lazy(() => import("./pages/AiTools").then((m) => ({ default: m.AiTools })));
const Applications = lazy(() =>
  import("./pages/Applications").then((m) => ({ default: m.Applications })),
);
const Dashboard = lazy(() => import("./pages/Dashboard").then((m) => ({ default: m.Dashboard })));
const DeepClean = lazy(() => import("./pages/DeepClean").then((m) => ({ default: m.DeepClean })));
const Device = lazy(() => import("./pages/Device").then((m) => ({ default: m.Device })));
const Features = lazy(() => import("./pages/Features").then((m) => ({ default: m.Features })));
const Firewall = lazy(() => import("./pages/Firewall").then((m) => ({ default: m.Firewall })));
const Incidents = lazy(() => import("./pages/Incidents").then((m) => ({ default: m.Incidents })));
const MemReduct = lazy(() => import("./pages/MemReduct").then((m) => ({ default: m.MemReduct })));
const Network = lazy(() => import("./pages/Network").then((m) => ({ default: m.Network })));
const Optimize = lazy(() => import("./pages/Optimize").then((m) => ({ default: m.Optimize })));
const Orphans = lazy(() => import("./pages/Orphans").then((m) => ({ default: m.Orphans })));
const Persistence = lazy(() =>
  import("./pages/Persistence").then((m) => ({ default: m.Persistence })),
);
const Policies = lazy(() => import("./pages/Policies").then((m) => ({ default: m.Policies })));
const Posture = lazy(() => import("./pages/Posture").then((m) => ({ default: m.Posture })));
const Processes = lazy(() => import("./pages/Processes").then((m) => ({ default: m.Processes })));
const Repair = lazy(() => import("./pages/Repair").then((m) => ({ default: m.Repair })));
const Reports = lazy(() => import("./pages/Reports").then((m) => ({ default: m.Reports })));
const Services = lazy(() => import("./pages/Services").then((m) => ({ default: m.Services })));
const Settings = lazy(() => import("./pages/Settings").then((m) => ({ default: m.Settings })));
const WinDebloat = lazy(() =>
  import("./pages/WinDebloat").then((m) => ({ default: m.WinDebloat })),
);

const PAGE_PREFETCH: Partial<Record<Tab, () => Promise<unknown>>> = {
  ai_tools: () => import("./pages/AiTools"),
  applications: () => import("./pages/Applications"),
  privacy: () => import("./pages/Dashboard"),
  deep_clean: () => import("./pages/DeepClean"),
  device: () => import("./pages/Device"),
  features: () => import("./pages/Features"),
  firewall: () => import("./pages/Firewall"),
  incidents: () => import("./pages/Incidents"),
  mem_reduct: () => import("./pages/MemReduct"),
  network: () => import("./pages/Network"),
  optimize: () => import("./pages/Optimize"),
  persistence: () => import("./pages/Persistence"),
  policies: () => import("./pages/Policies"),
  posture: () => import("./pages/Posture"),
  processes: () => import("./pages/Processes"),
  repair: () => import("./pages/Repair"),
  reports: () => import("./pages/Reports"),
  services: () => import("./pages/Services"),
  settings: () => import("./pages/Settings"),
  win_debloat: () => import("./pages/WinDebloat"),
};

class PageErrorBoundary extends Component<
  { children: ReactNode; resetKey: string },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidUpdate(prevProps: { resetKey: string }) {
    if (prevProps.resetKey !== this.props.resetKey && this.state.error) {
      this.setState({ error: null });
    }
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {}

  render() {
    if (this.state.error) {
      return (
        <div className="surface-card space-y-3 p-6">
          <div className="text-sm font-semibold" style={{ color: "var(--status-critical-text)" }}>
            Failed to load view
          </div>
          <div className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>
            {this.state.error.message}
          </div>
          <button
            type="button"
            onClick={() => this.setState({ error: null })}
            className="btn-secondary cursor-pointer rounded-md px-3 py-1.5 text-xs font-semibold"
          >
            Retry
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

type Tab =
  | "overview"
  | "posture"
  | "incidents"
  | "applications"
  | "processes"
  | "network"
  | "persistence"
  | "ai_tools"
  | "firewall"
  | "privacy"
  | "deep_clean"
  | "win_debloat"
  | "optimize"
  | "features"
  | "mem_reduct"
  | "repair"
  | "device"
  | "services"
  | "policies"
  | "reports"
  | "settings";

const TAB_META: Record<Tab, { title: string; subtitle: string }> = {
  overview: {
    title: "Overview",
    subtitle: "Local posture coverage, findings requiring review, and collector health.",
  },
  posture: {
    title: "Security Posture",
    subtitle: "Windows configuration checks with observed evidence and honest Unknown states.",
  },
  incidents: {
    title: "Incidents",
    subtitle: "Correlated findings with severity, confidence, and evidence.",
  },
  applications: {
    title: "Applications",
    subtitle: "Installed software inventory across HKLM and HKCU Uninstall keys.",
  },
  processes: {
    title: "Processes",
    subtitle: "Running process metadata, memory usage, and on-demand Authenticode checks.",
  },
  network: {
    title: "Network",
    subtitle: "Active IPv4 and IPv6 TCP/UDP endpoints mapped to owning processes.",
  },
  persistence: {
    title: "Persistence",
    subtitle: "Startup Run keys, Startup folders, and Scheduled Tasks.",
  },
  ai_tools: {
    title: "AI Tools",
    subtitle: "Local MCP and agent configuration audit with secret redaction.",
  },
  firewall: {
    title: "Firewall",
    subtitle: "Windows Firewall profiles, rules, and reversible block rule approval.",
  },
  privacy: {
    title: "Privacy",
    subtitle: "ConsentStore permissions, auto-revoke leases, orphan cleanup, and observability matrix.",
  },
  deep_clean: {
    title: "Deep Clean",
    subtitle: "Temp, Windows Update, browser, and developer project cache cleanup with approval preview.",
  },
  win_debloat: {
    title: "Win Debloat",
    subtitle: "Reversible Windows telemetry, AI/privacy policies, Appx cleanup, and service presets.",
  },
  optimize: {
    title: "Optimize",
    subtitle: "Power plans, Windows Update mode, and 40 reversible system/gaming/kernel tweaks.",
  },
  features: {
    title: "Windows Features",
    subtitle: "Reversible UI, Explorer, Taskbar, and privacy system toggles.",
  },
  mem_reduct: {
    title: "Memory Killer",
    subtitle: "Native Windows working set, standby list, and system cache memory reduction.",
  },
  repair: {
    title: "System Repair",
    subtitle: "DISM, SFC, and CHKDSK integrity checks plus Windows diagnostic utilities.",
  },
  device: {
    title: "Device & Drivers",
    subtitle: "Hardware specifications and DISM driver backup export.",
  },
  services: {
    title: "Services",
    subtitle: "Inspect Windows services, change startup modes, and start/stop/restart services.",
  },
  policies: {
    title: "Policies",
    subtitle: "Audit and remove configured HKLM/HKCU Group Policy registry entries with backup.",
  },
  reports: {
    title: "Reports",
    subtitle: "Export local JSON, CSV, and HTML snapshots without cloud upload.",
  },
  settings: {
    title: "Settings",
    subtitle: "Local retention, auto-revoke defaults, and notification preferences.",
  },
};

const NAV_GROUPS: {
  label: string;
  items: { id: Tab; label: string; icon: typeof Shield }[];
}[] = [
  {
    label: "Home",
    items: [{ id: "overview", label: "Overview", icon: Activity }],
  },
  {
    label: "Maintenance & Tweaks",
    items: [
      { id: "deep_clean", label: "Deep Clean", icon: Trash2 },
      { id: "win_debloat", label: "Win Debloat", icon: SlidersHorizontal },
      { id: "optimize", label: "Optimize", icon: Gauge },
      { id: "features", label: "Features", icon: Sliders },
      { id: "mem_reduct", label: "Memory Killer", icon: MemoryStick },
      { id: "repair", label: "Repair", icon: Wrench },
    ],
  },
  {
    label: "Observability",
    items: [
      { id: "posture", label: "Security Posture", icon: ShieldCheck },
      { id: "incidents", label: "Incidents", icon: AlertTriangle },
    ],
  },
  {
    label: "System & Telemetry",
    items: [
      { id: "device", label: "Device", icon: Laptop },
      { id: "applications", label: "Applications", icon: HardDrive },
      { id: "processes", label: "Processes", icon: Terminal },
      { id: "services", label: "Services", icon: Cog },
      { id: "network", label: "Network", icon: Globe },
      { id: "persistence", label: "Startup & Persistence", icon: Shield },
      { id: "policies", label: "Policies", icon: FileCheck2 },
      { id: "ai_tools", label: "AI Tools", icon: Bot },
    ],
  },
  {
    label: "Controls & Output",
    items: [
      { id: "firewall", label: "Firewall", icon: Flame },
      { id: "privacy", label: "Privacy", icon: Lock },
      { id: "reports", label: "Reports", icon: FileText },
      { id: "settings", label: "Settings", icon: SettingsIcon },
    ],
  },
];

const MAX_KEPT_TABS = 4;

export default function App() {
  const [tab, setTab] = useState<Tab>("overview");
  const [keptTabs, setKeptTabs] = useState<Tab[]>(["overview"]);
  const [, startTransition] = useTransition();
  const [privacySubTab, setPrivacySubTab] = useState<"permissions" | "system" | "orphans" | "matrix">("permissions");
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    const saved = localStorage.getItem("bakwansec-theme");
    return saved === "light" ? "light" : "dark";
  });
  const [collapsed, setCollapsed] = useState(false);

  const [permissions, setPermissions] = useState<AppPermission[]>([]);
  const [leases, setLeases] = useState<PermissionLease[]>([]);
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [isAdmin, setIsAdmin] = useState<boolean>(false);

  const [drawerFinding, setDrawerFinding] = useState<FindingDetail | null>(null);
  const [remediationPreview, setRemediationPreview] = useState<RemediationPreview | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const toastTimer = useRef<number | null>(null);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("bakwansec-theme", theme);
  }, [theme]);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 3000);
  }, []);

  const navigateTo = useCallback((next: Tab) => {
    startTransition(() => {
      setKeptTabs((prev) => {
        const rest = prev.filter((t) => t !== next && t !== "overview");
        const ordered = next === "overview" ? ["overview" as Tab, ...rest] : ["overview" as Tab, next, ...rest];
        return ordered.slice(0, MAX_KEPT_TABS);
      });
      setTab(next);
    });
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const [permsData, leasesData, logsData, settingsData, elevated, incData] =
        await Promise.all([
          listPermissions(),
          listActiveLeases(),
          listAuditLogs(100),
          getSettings(),
          getElevationStatus(),
          listIncidents(),
        ]);
      setPermissions(permsData);
      setLeases(leasesData);
      setLogs(logsData);
      setSettings(settingsData);
      setIsAdmin(elevated);
      setIncidents(incData);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let disposed = { current: false };
    refreshAll();
    const unlistenPromise = listen("permissions-updated", () => {
      if (!disposed.current) {
        clearAllCache();
        refreshAll();
      }
    });
    return () => {
      disposed.current = true;
      unlistenPromise.then((unlisten) => unlisten());
      if (toastTimer.current) window.clearTimeout(toastTimer.current);
    };
  }, [refreshAll]);

  const handleScanNow = async () => {
    setScanning(true);
    try {
      await Promise.all([scanPermissions(), scanSecurityPosture()]);
      clearAllCache();
      await refreshAll();
      showToast("Security posture and ConsentStore scan complete.");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
    }
  };

  const orphanCount = permissions.filter((p) => p.current_status === "orphaned").length;
  const openIncidentCount = incidents.filter((i) => i.status !== "resolved").length;
  const meta = TAB_META[tab];

  return (
    <div className="flex h-screen flex-col overflow-hidden">
      <div className="flex min-h-0 flex-1 overflow-hidden">
        <aside
          aria-label="Primary Navigation"
          className="sidebar-shell relative flex shrink-0 flex-col overflow-hidden"
          style={{
            width: collapsed ? "64px" : "216px",
            background: "var(--bg-sidebar)",
            borderRight: "1px solid var(--border-subtle)",
          }}
        >
          <div
            className="flex h-[56px] shrink-0 items-center justify-between overflow-hidden px-[14px]"
            style={{ borderBottom: "1px solid var(--border-subtle)" }}
          >
            <div className="flex min-w-0 items-center gap-2.5">
              <button
                type="button"
                onClick={() => collapsed && setCollapsed(false)}
                title={collapsed ? "Expand sidebar" : undefined}
                aria-label={collapsed ? "Expand sidebar" : "BakwanSEC"}
                className={`flex h-10 w-10 shrink-0 items-center justify-center ${
                  collapsed ? "cursor-pointer hover:bg-white/5" : "cursor-default"
                }`}
              >
                <img
                  src="/logo.png"
                  alt="BakwanSEC logo"
                  width={28}
                  height={28}
                  className="h-7 w-7 object-contain"
                />
              </button>
              <div
                className={`min-w-0 whitespace-nowrap transition-opacity duration-150 ${
                  collapsed ? "pointer-events-none opacity-0" : "opacity-100"
                }`}
              >
                <div className="text-[15px] font-bold leading-tight">
                  Bakwan<span style={{ color: "var(--accent-text)" }}>SEC</span>
                </div>
              </div>
            </div>

            <button
              type="button"
              onClick={() => setCollapsed(true)}
              aria-label="Collapse sidebar"
              tabIndex={collapsed ? -1 : 0}
              className={`btn-secondary flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center transition-opacity duration-150 ${
                collapsed ? "pointer-events-none opacity-0" : "opacity-100"
              }`}
            >
              <PanelLeftClose className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>

          <nav className="flex-1 space-y-1.5 overflow-y-auto overflow-x-hidden py-2">
            {NAV_GROUPS.map((group, groupIdx) => (
              <div key={group.label}>
                <div className="relative flex h-6 items-center px-[18px]">
                  <span
                    className={`whitespace-nowrap text-xs font-semibold transition-opacity duration-150 ${
                      collapsed ? "opacity-0" : "opacity-100"
                    }`}
                    style={{ color: "var(--text-muted)" }}
                  >
                    {group.label}
                  </span>
                  {groupIdx > 0 && (
                    <div
                      className={`absolute inset-x-4 transition-opacity duration-150 ${
                        collapsed ? "opacity-100" : "pointer-events-none opacity-0"
                      }`}
                      style={{ borderTop: "1px solid var(--border-subtle)" }}
                    />
                  )}
                </div>

                <div className="space-y-0.5 px-[14px]">
                  {group.items.map((item) => {
                    const Icon = item.icon;
                    const active = tab === item.id;
                    const badge =
                      item.id === "incidents"
                        ? openIncidentCount
                        : item.id === "privacy"
                          ? orphanCount
                          : 0;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        title={collapsed ? item.label : undefined}
                        onMouseEnter={() => {
                          PAGE_PREFETCH[item.id]?.();
                          prefetchTabData(item.id);
                        }}
                        onFocus={() => {
                          PAGE_PREFETCH[item.id]?.();
                          prefetchTabData(item.id);
                        }}
                        onClick={() => navigateTo(item.id)}
                        className={`relative flex h-[36px] w-full cursor-pointer items-center overflow-hidden rounded-[8px] whitespace-nowrap text-sm font-medium transition-colors duration-150 ${
                          active ? "carbon-nav-active" : ""
                        }`}
                        style={{
                          background: active ? undefined : "transparent",
                          color: active ? "var(--text-primary)" : "var(--text-secondary)",
                        }}
                      >
                        <span className="flex h-[36px] w-10 shrink-0 items-center justify-center">
                          <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                        </span>
                        <span
                          className={`flex-1 truncate text-left transition-opacity duration-150 ${
                            collapsed ? "opacity-0" : "opacity-100"
                          }`}
                        >
                          {item.label}
                        </span>
                        {badge > 0 && (
                          <>
                            <span
                              className={`mr-2.5 text-xs font-medium tabular-nums transition-opacity duration-150 ${
                                collapsed ? "opacity-0" : "opacity-100"
                              }`}
                              style={{
                                color: active ? "var(--accent-text)" : "var(--text-muted)",
                              }}
                            >
                              {badge}
                            </span>
                            <span
                              className={`absolute right-1.5 top-1.5 h-2 w-2 rounded-full transition-opacity duration-150 ${
                                collapsed ? "opacity-100" : "opacity-0"
                              }`}
                              style={{ background: "var(--status-warning-bar)" }}
                            />
                          </>
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </nav>

          <div
            className="shrink-0 space-y-2 overflow-hidden px-[14px] py-3"
            style={{ borderTop: "1px solid var(--border-subtle)" }}
          >
            {collapsed && (
              <button
                type="button"
                onClick={() => setCollapsed(false)}
                title="Expand sidebar"
                aria-label="Expand sidebar"
                className="btn-secondary flex h-10 w-10 cursor-pointer items-center justify-center"
              >
                <PanelLeftOpen className="h-4 w-4" aria-hidden="true" />
              </button>
            )}
            <div
              title={isAdmin ? "Admin (HKCU + HKLM)" : "User Mode (HKCU)"}
              className="inset-box flex h-10 items-center overflow-hidden whitespace-nowrap text-xs"
            >
              <span className="flex h-10 w-10 shrink-0 items-center justify-center">
                <ShieldCheck
                  className="h-4 w-4"
                  style={{
                    color: isAdmin ? "var(--status-secure-text)" : "var(--text-muted)",
                  }}
                  aria-hidden="true"
                />
              </span>
              <span
                className={`truncate pr-3 font-medium transition-opacity duration-150 ${
                  collapsed ? "opacity-0" : "opacity-100"
                }`}
                style={{
                  color: isAdmin ? "var(--status-secure-text)" : "var(--text-secondary)",
                }}
              >
                {isAdmin ? "Admin (HKCU + HKLM)" : "User Mode (HKCU)"}
              </span>
            </div>
            {!isAdmin && !collapsed && (
              <button
                type="button"
                onClick={() => {
                  relaunchAsAdmin().catch((err) =>
                    setError(err instanceof Error ? err.message : String(err)),
                  );
                }}
                className="btn-secondary min-h-[40px] w-full cursor-pointer whitespace-nowrap px-3 text-xs font-medium"
              >
                Run as Admin
              </button>
            )}
          </div>
        </aside>

        <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <header
            className="flex h-[56px] shrink-0 items-center justify-between gap-4 px-5"
            style={{
              background: "var(--bg-surface)",
              borderBottom: "1px solid var(--border-subtle)",
            }}
          >
            <div className="flex min-w-0 items-center gap-3">
              <h1 className="truncate text-base font-semibold leading-tight">{meta.title}</h1>
            </div>

            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                disabled={scanning}
                onClick={handleScanNow}
                className="btn-primary inline-flex h-[34px] cursor-pointer items-center gap-1.5 rounded-full px-4 text-xs disabled:cursor-not-allowed disabled:opacity-50"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${scanning ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
                <span>{scanning ? "Scanning..." : "Run Scan"}</span>
              </button>

              <button
                type="button"
                aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
                onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
                className="icon-btn-circle"
              >
                {theme === "dark" ? (
                  <Sun className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <Moon className="h-3.5 w-3.5" aria-hidden="true" />
                )}
              </button>
            </div>
          </header>

          <main className="main-pane min-h-0 flex-1 overflow-y-auto p-5">
            <div className="w-full">
            <PageErrorBoundary resetKey={tab}>
            <Suspense
              fallback={
                <div className="surface-card p-6 text-xs" style={{ color: "var(--text-muted)" }}>
                  Loading view...
                </div>
              }
            >
            {keptTabs.includes("overview") && (
              <div className={tab === "overview" ? "tab-panel-active" : "hidden"}>
                <Overview
                  logs={logs}
                  permissions={permissions}
                  leases={leases}
                  isAdmin={isAdmin}
                  active={tab === "overview"}
                  onNavigate={(t) => navigateTo(t as Tab)}
                  onOpenFinding={setDrawerFinding}
                  onRunInitialScan={handleScanNow}
                />
              </div>
            )}
            {keptTabs.includes("posture") && (
              <div className={tab === "posture" ? "tab-panel-active" : "hidden"}>
                <Posture onOpenFinding={setDrawerFinding} onToast={showToast} />
              </div>
            )}
            {keptTabs.includes("incidents") && (
              <div className={tab === "incidents" ? "tab-panel-active" : "hidden"}>
                <Incidents onOpenFinding={setDrawerFinding} onChanged={refreshAll} />
              </div>
            )}
            {keptTabs.includes("applications") && (
              <div className={tab === "applications" ? "tab-panel-active" : "hidden"}>
                <Applications />
              </div>
            )}
            {keptTabs.includes("processes") && (
              <div className={tab === "processes" ? "tab-panel-active" : "hidden"}>
                <Processes active={tab === "processes"} onRequestRemediation={setRemediationPreview} />
              </div>
            )}
            {keptTabs.includes("network") && (
              <div className={tab === "network" ? "tab-panel-active" : "hidden"}>
                <Network
                  active={tab === "network"}
                  onRequestRemediation={setRemediationPreview}
                  onToast={showToast}
                />
              </div>
            )}
            {keptTabs.includes("persistence") && (
              <div className={tab === "persistence" ? "tab-panel-active" : "hidden"}>
                <Persistence
                  onRequestRemediation={setRemediationPreview}
                  onToast={showToast}
                />
              </div>
            )}
            {keptTabs.includes("ai_tools") && (
              <div className={tab === "ai_tools" ? "tab-panel-active" : "hidden"}>
                <AiTools />
              </div>
            )}
            {keptTabs.includes("firewall") && (
              <div className={tab === "firewall" ? "tab-panel-active" : "hidden"}>
                <Firewall onRequestRemediation={setRemediationPreview} />
              </div>
            )}
            {keptTabs.includes("deep_clean") && (
              <div className={tab === "deep_clean" ? "tab-panel-active" : "hidden"}>
                <DeepClean
                  isAdmin={isAdmin}
                  onRequestRemediation={setRemediationPreview}
                  onToast={showToast}
                />
              </div>
            )}
            {keptTabs.includes("win_debloat") && (
              <div className={tab === "win_debloat" ? "tab-panel-active" : "hidden"}>
                <WinDebloat
                  isAdmin={isAdmin}
                  onRequestRemediation={setRemediationPreview}
                  onToast={showToast}
                />
              </div>
            )}
            {keptTabs.includes("optimize") && (
              <div className={tab === "optimize" ? "tab-panel-active" : "hidden"}>
                <Optimize
                  isAdmin={isAdmin}
                  onToast={showToast}
                />
              </div>
            )}
            {keptTabs.includes("features") && (
              <div className={tab === "features" ? "tab-panel-active" : "hidden"}>
                <Features
                  isAdmin={isAdmin}
                  onToast={showToast}
                />
              </div>
            )}
            {keptTabs.includes("repair") && (
              <div className={tab === "repair" ? "tab-panel-active" : "hidden"}>
                <Repair
                  isAdmin={isAdmin}
                  onRequestRemediation={setRemediationPreview}
                  onToast={showToast}
                />
              </div>
            )}
            {keptTabs.includes("device") && (
              <div className={tab === "device" ? "tab-panel-active" : "hidden"}>
                <Device isAdmin={isAdmin} onToast={showToast} />
              </div>
            )}
            {keptTabs.includes("services") && (
              <div className={tab === "services" ? "tab-panel-active" : "hidden"}>
                <Services isAdmin={isAdmin} onToast={showToast} />
              </div>
            )}
            {keptTabs.includes("policies") && (
              <div className={tab === "policies" ? "tab-panel-active" : "hidden"}>
                <Policies
                  isAdmin={isAdmin}
                  onRequestRemediation={setRemediationPreview}
                  onToast={showToast}
                />
              </div>
            )}
            {keptTabs.includes("mem_reduct") && (
              <div className={tab === "mem_reduct" ? "tab-panel-active" : "hidden"}>
                <MemReduct
                  isAdmin={isAdmin}
                  active={tab === "mem_reduct"}
                  onRelaunchAdmin={() => {
                    relaunchAsAdmin().catch((err) =>
                      setError(err instanceof Error ? err.message : String(err)),
                    );
                  }}
                  onToast={showToast}
                />
              </div>
            )}
            {keptTabs.includes("reports") && (
              <div className={tab === "reports" ? "tab-panel-active" : "hidden"}>
                <Reports />
              </div>
            )}

            {keptTabs.includes("privacy") && (
              <div className={tab === "privacy" ? "tab-panel-active" : "hidden"}>
              <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-4">
                <div className="flex shrink-0 flex-wrap items-center justify-between gap-3">
                  <div className="segmented-track" role="tablist" aria-label="Privacy sections">
                    <button
                      type="button"
                      role="tab"
                      aria-selected={privacySubTab === "permissions"}
                      onClick={() => setPrivacySubTab("permissions")}
                      className={`segmented-btn ${
                        privacySubTab === "permissions" ? "segmented-btn-active" : ""
                      }`}
                    >
                      App Permissions
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={privacySubTab === "system"}
                      onClick={() => setPrivacySubTab("system")}
                      className={`segmented-btn ${
                        privacySubTab === "system" ? "segmented-btn-active" : ""
                      }`}
                    >
                      System Privacy (34)
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={privacySubTab === "orphans"}
                      onClick={() => setPrivacySubTab("orphans")}
                      className={`segmented-btn ${
                        privacySubTab === "orphans" ? "segmented-btn-active" : ""
                      }`}
                    >
                      Orphaned Keys ({orphanCount})
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={privacySubTab === "matrix"}
                      onClick={() => setPrivacySubTab("matrix")}
                      className={`segmented-btn ${
                        privacySubTab === "matrix" ? "segmented-btn-active" : ""
                      }`}
                    >
                      Observability Matrix
                    </button>
                  </div>
                </div>

                {privacySubTab === "system" ? (
                  <SystemTweaksPanel section="privacy" isAdmin={isAdmin} onToast={showToast} />
                ) : privacySubTab === "matrix" ? (
                  <div className="surface-card p-5">
                    <div className="text-sm font-semibold">Privacy Observability Matrix</div>
                    <p className="mt-1 text-xs" style={{ color: "var(--text-muted)" }}>
                      Honest boundary of what BakwanSEC directly observes, infers, or intentionally leaves unmonitored.
                    </p>
                    <div className="mt-4 grid gap-3 text-xs md:grid-cols-3">
                      <div className="inset-box p-3.5">
                        <div className="font-semibold" style={{ color: "var(--status-secure-text)" }}>
                          Observed (Direct)
                        </div>
                        <p className="mt-1.5 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                          Windows CapabilityAccessManager ConsentStore (HKCU/HKLM) grants and orphaned keys.
                        </p>
                      </div>
                      <div className="inset-box p-3.5">
                        <div className="font-semibold" style={{ color: "var(--status-warning-text)" }}>
                          Inferred (Heuristic)
                        </div>
                        <p className="mt-1.5 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                          Process lifetime matching for multi-process on_exit auto-revoke leases.
                        </p>
                      </div>
                      <div className="inset-box p-3.5">
                        <div className="font-semibold" style={{ color: "var(--text-muted)" }}>
                          Not Observable
                        </div>
                        <p className="mt-1.5 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                          No TLS decryption, no universal clipboard spying, and no hidden cloud upload.
                        </p>
                      </div>
                    </div>
                  </div>
                ) : privacySubTab === "permissions" ? (
                  <Dashboard
                    permissions={permissions}
                    leases={leases}
                    logs={logs}
                    defaultTtlMinutes={settings?.default_ttl_minutes ?? 30}
                    loading={loading}
                    error={error}
                    onRevokeNow={async (id) => {
                      const res = await revokePermissionNow(id);
                      await refreshAll();
                      showToast(res.note || "Permission set to Deny.");
                      return res;
                    }}
                    onToggleTrust={async (id, trusted) => {
                      await setPermissionTrusted(id, trusted);
                      await refreshAll();
                      showToast(trusted ? "App marked as trusted." : "Trust removed.");
                    }}
                    onCreateLease={async (id, mode: RevokeMode, minutes) => {
                      if (mode === "ttl") {
                        await createTtlLease(id, minutes);
                        showToast(`Auto-revoke scheduled in ${minutes}m.`);
                      } else {
                        await createOnExitLease(id);
                        showToast("Auto-revoke on process exit started.");
                      }
                      await refreshAll();
                    }}
                    onCancelLease={async (leaseId) => {
                      await cancelLease(leaseId);
                      await refreshAll();
                      showToast("Lease cancelled.");
                    }}
                  />
                ) : (
                  <Orphans
                    permissions={permissions}
                    loading={loading}
                    error={error}
                    onCleanOrphan={async (id) => {
                      await cleanOrphanPermission(id);
                      await refreshAll();
                      showToast("Orphaned registry key removed.");
                    }}
                  />
                )}
              </div>
              </div>
            )}

            {keptTabs.includes("settings") && (
              <div className={tab === "settings" ? "tab-panel-active" : "hidden"}>
                <Settings
                  settings={settings}
                  loading={loading}
                  error={error}
                  onSave={async (next) => {
                    await updateSettings(next);
                    await refreshAll();
                    showToast("Settings saved.");
                  }}
                />
              </div>
            )}
            </Suspense>
            </PageErrorBoundary>
            </div>
          </main>
        </div>
      </div>

      <DetailDrawer finding={drawerFinding} onClose={() => setDrawerFinding(null)} />
      <RemediationModal
        preview={remediationPreview}
        onClose={() => setRemediationPreview(null)}
      />

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-11 right-4 z-50 rounded-lg px-4 py-2.5 text-xs font-medium shadow-lg"
          style={{
            background: "var(--bg-surface)",
            border: "1px solid var(--accent)",
            borderLeft: "3px solid var(--accent)",
            color: "var(--text-primary)",
          }}
        >
          {toast}
        </div>
      )}
    </div>
  );
}
