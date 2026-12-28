import { Component, type ErrorInfo, type ReactNode, Suspense, lazy, useCallback, useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  Activity,
  AlertTriangle,
  Bot,
  FileCheck,
  FileText,
  Flame,
  Globe,
  HardDrive,
  Lock,
  MemoryStick,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  Settings as SettingsIcon,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Terminal,
  Trash2,
} from "lucide-react";
import { DetailDrawer, type FindingDetail } from "./components/DetailDrawer";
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
  relaunchAsAdmin,
  revokePermissionNow,
  scanPermissions,
  scanSecurityPosture,
  setPermissionTrusted,
  updateSettings,
} from "./lib/tauri";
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
const FileIntegrity = lazy(() =>
  import("./pages/FileIntegrity").then((m) => ({ default: m.FileIntegrity })),
);
const Firewall = lazy(() => import("./pages/Firewall").then((m) => ({ default: m.Firewall })));
const Incidents = lazy(() => import("./pages/Incidents").then((m) => ({ default: m.Incidents })));
const MemReduct = lazy(() => import("./pages/MemReduct").then((m) => ({ default: m.MemReduct })));
const Network = lazy(() => import("./pages/Network").then((m) => ({ default: m.Network })));
const Orphans = lazy(() => import("./pages/Orphans").then((m) => ({ default: m.Orphans })));
const Persistence = lazy(() =>
  import("./pages/Persistence").then((m) => ({ default: m.Persistence })),
);
const Posture = lazy(() => import("./pages/Posture").then((m) => ({ default: m.Posture })));
const Processes = lazy(() => import("./pages/Processes").then((m) => ({ default: m.Processes })));
const Reports = lazy(() => import("./pages/Reports").then((m) => ({ default: m.Reports })));
const Settings = lazy(() => import("./pages/Settings").then((m) => ({ default: m.Settings })));
const WinDebloat = lazy(() =>
  import("./pages/WinDebloat").then((m) => ({ default: m.WinDebloat })),
);

class PageErrorBoundary extends Component<
  { children: ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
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
  | "fim"
  | "persistence"
  | "ai_tools"
  | "firewall"
  | "privacy"
  | "deep_clean"
  | "win_debloat"
  | "mem_reduct"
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
  fim: {
    title: "File Integrity",
    subtitle: "SHA-256 baseline verification for selected system and configuration files.",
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
  mem_reduct: {
    title: "Memory Killer",
    subtitle: "Native Windows working set, standby list, and system cache memory reduction.",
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
      { id: "mem_reduct", label: "Memory Killer", icon: MemoryStick },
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
      { id: "applications", label: "Applications", icon: HardDrive },
      { id: "processes", label: "Processes", icon: Terminal },
      { id: "network", label: "Network", icon: Globe },
      { id: "fim", label: "File Integrity", icon: FileCheck },
      { id: "persistence", label: "Persistence", icon: Shield },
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

export default function App() {
  const [tab, setTab] = useState<Tab>("overview");
  const [privacySubTab, setPrivacySubTab] = useState<"permissions" | "orphans" | "matrix">("permissions");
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
            width: collapsed ? "68px" : "260px",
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
                        onClick={() => setTab(item.id)}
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
            <PageErrorBoundary key={tab}>
            <Suspense
              fallback={
                <div className="surface-card p-6 text-xs" style={{ color: "var(--text-muted)" }}>
                  Loading view...
                </div>
              }
            >
            {tab === "overview" && (
              <Overview
                logs={logs}
                permissions={permissions}
                leases={leases}
                isAdmin={isAdmin}
                onNavigate={(t) => setTab(t as Tab)}
                onOpenFinding={setDrawerFinding}
                onRunInitialScan={handleScanNow}
              />
            )}
            {tab === "posture" && <Posture onOpenFinding={setDrawerFinding} />}
            {tab === "incidents" && <Incidents onOpenFinding={setDrawerFinding} />}
            {tab === "applications" && <Applications />}
            {tab === "processes" && <Processes />}
            {tab === "network" && (
              <Network
                onRequestRemediation={setRemediationPreview}
                onToast={showToast}
              />
            )}
            {tab === "fim" && <FileIntegrity />}
            {tab === "persistence" && <Persistence />}
            {tab === "ai_tools" && <AiTools />}
            {tab === "firewall" && (
              <Firewall onRequestRemediation={setRemediationPreview} />
            )}
            {tab === "deep_clean" && (
              <DeepClean
                isAdmin={isAdmin}
                onRequestRemediation={setRemediationPreview}
                onToast={showToast}
              />
            )}
            {tab === "win_debloat" && (
              <WinDebloat
                isAdmin={isAdmin}
                onRequestRemediation={setRemediationPreview}
                onToast={showToast}
              />
            )}
            {tab === "mem_reduct" && (
              <MemReduct
                isAdmin={isAdmin}
                onRelaunchAdmin={() => {
                  relaunchAsAdmin().catch((err) =>
                    setError(err instanceof Error ? err.message : String(err)),
                  );
                }}
                onToast={showToast}
              />
            )}
            {tab === "reports" && <Reports />}

            {tab === "privacy" && (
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

                {privacySubTab === "matrix" ? (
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
                      await revokePermissionNow(id);
                      await refreshAll();
                      showToast("Permission set to Deny.");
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
            )}

            {tab === "settings" && (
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
