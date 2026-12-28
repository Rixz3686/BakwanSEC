import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FileText,
  Flame,
  HardDrive,
  Lock,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
} from "lucide-react";
import type { FindingDetail } from "../components/DetailDrawer";
import { StatusBadge } from "../components/StatusBadge";
import { formatAuditAction } from "../lib/format";
import {
  getDeepCleanOverview,
  getSecurityOverview,
  getSystemInventory,
  listIncidents,
  listSecurityChecks,
} from "../lib/tauri";
import type { DeepCleanOverview } from "../types/maintenance";
import type { AppPermission, AuditLog, PermissionLease } from "../types/permission";
import type {
  Incident,
  SecurityCheck,
  SecurityOverview,
  SystemInventory,
} from "../types/security";

interface OverviewProps {
  logs: AuditLog[];
  permissions: AppPermission[];
  leases: PermissionLease[];
  isAdmin: boolean;
  onNavigate: (tab: string) => void;
  onOpenFinding: (finding: FindingDetail) => void;
  onRunInitialScan: () => void;
}

const COLLECTOR_META: Record<string, { label: string; tab: string }> = {
  ai_tools: { label: "AI Tools", tab: "ai_tools" },
  applications: { label: "Applications", tab: "applications" },
  fim: { label: "File Integrity", tab: "fim" },
  firewall: { label: "Firewall", tab: "firewall" },
  network: { label: "Network", tab: "network" },
  persistence: { label: "Persistence", tab: "persistence" },
  posture: { label: "Security Posture", tab: "posture" },
  processes: { label: "Processes", tab: "processes" },
};

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "N/A";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("id-ID", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function formatGB(bytes: number): string {
  const gb = bytes / (1024 * 1024 * 1024);
  return `${gb.toLocaleString("id-ID", {
    minimumFractionDigits: 1,
    maximumFractionDigits: 1,
  })} GB`;
}

export function Overview({
  logs,
  permissions,
  leases,
  isAdmin,
  onNavigate,
  onOpenFinding,
  onRunInitialScan,
}: OverviewProps) {
  const [overview, setOverview] = useState<SecurityOverview | null>(null);
  const [checks, setChecks] = useState<SecurityCheck[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [inventory, setInventory] = useState<SystemInventory | null>(null);
  const [cleanOverview, setCleanOverview] = useState<DeepCleanOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.all([
      getSecurityOverview(),
      listSecurityChecks(),
      listIncidents(),
      getSystemInventory(),
      getDeepCleanOverview(false),
    ])
      .then(([ov, chk, inc, inv, clean]) => {
        if (!active) return;
        setOverview(ov);
        setChecks(chk);
        setIncidents(inc);
        setInventory(inv);
        setCleanOverview(clean);
        setError(null);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [logs]);

  const privacyStats = useMemo(() => {
    const allowed = permissions.filter((p) => p.current_status === "allow").length;
    const orphaned = permissions.filter((p) => p.current_status === "orphaned").length;
    return { allowed, orphaned, leases: leases.length };
  }, [permissions, leases]);

  const storageStats = useMemo(() => {
    const drives = cleanOverview?.drives ?? [];
    return { drives };
  }, [cleanOverview]);

  if (loading) {
    return (
      <div
        className="surface-card flex h-56 items-center justify-center p-6 text-xs"
        style={{ color: "var(--text-muted)" }}
      >
        Loading security command center...
      </div>
    );
  }

  if (error || !overview) {
    return (
      <div
        className="surface-card space-y-2 p-5 text-sm"
        style={{ borderColor: "var(--status-critical-text)" }}
      >
        <div className="font-semibold" style={{ color: "var(--status-critical-text)" }}>
          Local Collector Error
        </div>
        <p style={{ color: "var(--text-secondary)" }}>
          {error ?? "Failed to query local SQLite telemetry."} Microsoft Defender and built-in Windows protections remain active.
        </p>
        <button
          type="button"
          onClick={onRunInitialScan}
          className="btn-secondary min-h-[40px] cursor-pointer rounded-lg px-4 text-xs"
        >
          Retry Scan
        </button>
      </div>
    );
  }

  const total =
    overview.secure_count +
    overview.warning_count +
    overview.critical_count +
    overview.unknown_count;

  if (total === 0) {
    return (
      <div className="surface-card p-8 text-center">
        <h2 className="text-base font-semibold">No Security Posture Snapshot Yet</h2>
        <p className="mt-1 text-xs" style={{ color: "var(--text-muted)" }}>
          Run an initial local posture scan to evaluate UAC, Firewall, Defender, and system state.
        </p>
        <button
          type="button"
          onClick={onRunInitialScan}
          className="btn-primary mt-4 min-h-[44px] cursor-pointer rounded-lg px-5 text-xs"
        >
          Run Initial Posture Scan
        </button>
      </div>
    );
  }

  const pct = (n: number) => `${Math.round((n / total) * 100)}%`;
  const secureRatio = Math.round((overview.secure_count / total) * 100);
  const attentionChecks = checks.filter((c) => c.status !== "secure");
  const openIncidents = incidents.filter((i) => i.status !== "resolved");
  const ramGb = inventory ? (inventory.total_memory_mb / 1024).toFixed(0) : "-";

  return (
    <div className="space-y-4">
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <button
          type="button"
          onClick={() => onNavigate("posture")}
          className="surface-card group flex min-h-[104px] cursor-pointer flex-col justify-between p-4 text-left transition-colors hover:border-[#4589ff]"
        >
          <div className="flex items-center justify-between text-xs">
            <span style={{ color: "var(--text-muted)" }}>Posture Coverage</span>
            <ShieldCheck className="h-4 w-4" style={{ color: "var(--status-secure-text)" }} aria-hidden="true" />
          </div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="font-mono text-2xl font-bold">{secureRatio}%</span>
            <span className="font-mono text-xs" style={{ color: "var(--text-secondary)" }}>
              {overview.secure_count}/{total} checks
            </span>
          </div>
          <div
            className="mt-2 h-1.5 w-full overflow-hidden"
            style={{ background: "var(--bg-inset)" }}
          >
            <div
              className="h-full"
              style={{ width: `${secureRatio}%`, background: "var(--status-secure-bar)" }}
            />
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate("incidents")}
          className="surface-card group flex min-h-[104px] cursor-pointer flex-col justify-between p-4 text-left transition-colors hover:border-[#4589ff]"
        >
          <div className="flex items-center justify-between text-xs">
            <span style={{ color: "var(--text-muted)" }}>Open Incidents</span>
            <AlertTriangle
              className="h-4 w-4"
              style={{
                color:
                  openIncidents.length > 0
                    ? "var(--status-critical-text)"
                    : "var(--status-secure-text)",
              }}
              aria-hidden="true"
            />
          </div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="font-mono text-2xl font-bold">{openIncidents.length}</span>
            <StatusBadge
              status={openIncidents.length > 0 ? "critical" : "secure"}
              label={openIncidents.length > 0 ? "Needs Review" : "All Clear"}
            />
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate("privacy")}
          className="surface-card group flex min-h-[104px] cursor-pointer flex-col justify-between p-4 text-left transition-colors hover:border-[#4589ff]"
        >
          <div className="flex items-center justify-between text-xs">
            <span style={{ color: "var(--text-muted)" }}>Privacy & Leases</span>
            <Lock className="h-4 w-4" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
          </div>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="font-mono text-2xl font-bold">{privacyStats.allowed}</span>
            <span className="font-mono text-xs" style={{ color: "var(--text-secondary)" }}>
              {privacyStats.leases} active leases
            </span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate("deep_clean")}
          className="surface-card group flex min-h-[104px] cursor-pointer flex-col justify-between p-4 text-left transition-colors hover:border-[#4589ff]"
        >
          <div className="flex items-center justify-between text-xs">
            <span style={{ color: "var(--text-muted)" }}>Storage Available</span>
            <HardDrive className="h-4 w-4" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
          </div>
          {storageStats.drives.length === 0 ? (
            <div className="mt-2 font-mono text-xs" style={{ color: "var(--text-muted)" }}>
              No drives detected
            </div>
          ) : (
            <div className="mt-2 space-y-1.5">
              {storageStats.drives.map((d) => {
                const used = Math.max(0, d.total_bytes - d.free_bytes);
                const usedPct = d.total_bytes > 0 ? Math.round((used / d.total_bytes) * 100) : 0;
                return (
                  <div key={d.letter} className="space-y-1">
                    <div className="flex items-baseline justify-between gap-2 font-mono text-xs">
                      <span className="font-semibold">
                        {d.letter.replace("\\", "")}
                      </span>
                      <span style={{ color: "var(--text-secondary)" }}>
                        {formatGB(d.free_bytes)} / {formatGB(d.total_bytes)} ({usedPct}%)
                      </span>
                    </div>
                    <div
                      className="h-1 w-full overflow-hidden"
                      style={{ background: "var(--bg-inset)" }}
                    >
                      <div
                        className="h-full"
                        style={{
                          width: `${usedPct}%`,
                          background:
                            usedPct > 85 ? "var(--status-critical-bar)" : "var(--accent)",
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </button>
      </section>

      <section className="surface-card p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold">Posture & Host Coverage</h2>
            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs" style={{ color: "var(--text-muted)" }}>
              {inventory && (
                <>
                  <span className="font-mono">{inventory.hostname}</span>
                  <span>|</span>
                  <span>{inventory.os_name} ({inventory.os_version})</span>
                  <span>|</span>
                  <span className="font-mono">{ramGb} GB RAM</span>
                  <span>|</span>
                </>
              )}
              <span
                className="font-semibold"
                style={{ color: isAdmin ? "var(--status-secure-text)" : "var(--status-warning-text)" }}
              >
                {isAdmin ? "Elevated (HKCU + HKLM)" : "User Mode (HKCU)"}
              </span>
            </div>
          </div>
          <div className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>
            Last scan: {formatDateTime(overview.last_scan_at)}
          </div>
        </div>

        <div
          className="mt-4 flex h-2.5 w-full overflow-hidden"
          style={{ background: "var(--bg-inset)" }}
          aria-label="Security posture coverage bar"
        >
          {overview.secure_count > 0 && (
            <div style={{ width: pct(overview.secure_count), background: "var(--status-secure-bar)" }} />
          )}
          {overview.warning_count > 0 && (
            <div style={{ width: pct(overview.warning_count), background: "var(--status-warning-bar)" }} />
          )}
          {overview.critical_count > 0 && (
            <div style={{ width: pct(overview.critical_count), background: "var(--status-critical-bar)" }} />
          )}
          {overview.unknown_count > 0 && (
            <div style={{ width: pct(overview.unknown_count), background: "var(--status-unknown-bar)" }} />
          )}
        </div>

        <div className="mt-3 flex flex-wrap gap-3 text-xs">
          {(
            [
              ["secure", overview.secure_count],
              ["warning", overview.warning_count],
              ["critical", overview.critical_count],
              ["unknown", overview.unknown_count],
            ] as const
          ).map(([status, count]) => (
            <button
              key={status}
              type="button"
              onClick={() => onNavigate("posture")}
              className="inset-box flex min-h-[40px] cursor-pointer items-center gap-2 px-3"
            >
              <StatusBadge status={status} />
              <span className="font-mono font-semibold">{count}</span>
            </button>
          ))}
        </div>
      </section>

      <div className="grid items-stretch gap-4 lg:grid-cols-3">
        <section className="surface-card flex h-full flex-col p-4 lg:col-span-2">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold">
                {attentionChecks.length === 0 && openIncidents.length === 0
                  ? "Verified Security Controls"
                  : "Findings & Active Incidents Requiring Review"}
              </h2>
              <button
                type="button"
                onClick={() =>
                  onNavigate(
                    openIncidents.length > 0 ? "incidents" : "posture",
                  )
                }
                className="btn-secondary min-h-[36px] cursor-pointer rounded-md px-2.5 text-xs"
              >
                View All
              </button>
            </div>

            {attentionChecks.length === 0 && openIncidents.length === 0 ? (
              <div className="mt-3 space-y-3">
                <div
                  className="inset-box flex items-center gap-2.5 px-3 py-2.5 text-xs"
                  style={{ borderColor: "var(--status-secure-bar)" }}
                >
                  <CheckCircle2
                    className="h-4 w-4 shrink-0"
                    style={{ color: "var(--status-secure-text)" }}
                    aria-hidden="true"
                  />
                  <span>
                    All {checks.length} local posture checks passed with 0 open incidents. Click any control below to inspect evidence.
                  </span>
                </div>
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-3">
                  {checks.map((chk, idx) => (
                    <button
                      key={chk.check_id}
                      type="button"
                      onClick={() =>
                        onOpenFinding({
                          title: chk.title,
                          status: chk.status,
                          category: chk.category,
                          whatFound: chk.explanation,
                          observedAt: chk.checked_at,
                          whyItMatters: chk.risk,
                          evidence: `Observed: ${chk.observed_value}\nExpected: ${chk.expected_value}`,
                          confidence: "high",
                          limitations: "Direct Registry policy read.",
                          recommendation: chk.recommendation,
                        })
                      }
                      className={`inset-box flex min-h-[58px] cursor-pointer items-center justify-between gap-2 px-3 py-2 text-left text-xs transition-colors hover:border-[#4589ff] ${
                        checks.length % 2 === 1 && idx === checks.length - 1
                          ? "sm:col-span-2 xl:col-span-1"
                          : ""
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="truncate font-medium">{chk.title}</div>
                        <div className="truncate font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                          {chk.observed_value}
                        </div>
                      </div>
                      <StatusBadge status={chk.status} />
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              <div className="mt-3 divide-y" style={{ borderColor: "var(--border-subtle)" }}>
                {openIncidents.map((inc) => (
                  <button
                    key={`inc-${inc.id}`}
                    type="button"
                    onClick={() =>
                      onOpenFinding({
                        title: inc.title,
                        status: inc.severity,
                        category: "Incident",
                        whatFound: inc.summary,
                        observedAt: inc.updated_at,
                        whyItMatters: "Correlated rule match from local Windows telemetry.",
                        evidence: inc.evidence,
                        confidence: inc.confidence,
                        limitations: "Local rule correlation; verify before remediation.",
                        recommendation: inc.recommendation,
                      })
                    }
                    className="flex min-h-[44px] w-full cursor-pointer items-center justify-between gap-3 py-2.5 text-left text-xs hover:opacity-90"
                  >
                    <div className="min-w-0">
                      <div className="truncate font-medium">{inc.title}</div>
                      <div className="truncate" style={{ color: "var(--text-muted)" }}>
                        {inc.summary}
                      </div>
                    </div>
                    <StatusBadge status={inc.severity} />
                  </button>
                ))}

                {attentionChecks.map((chk) => (
                  <button
                    key={chk.check_id}
                    type="button"
                    onClick={() =>
                      onOpenFinding({
                        title: chk.title,
                        status: chk.status,
                        category: chk.category,
                        whatFound: chk.explanation,
                        observedAt: chk.checked_at,
                        whyItMatters: chk.risk,
                        evidence: `Observed: ${chk.observed_value}\nExpected: ${chk.expected_value}`,
                        confidence: chk.status === "unknown" ? "low" : "high",
                        limitations:
                          chk.status === "unknown"
                            ? "Registry key or provider unreadable without elevation or OS support."
                            : "Direct Registry policy read.",
                        recommendation: chk.recommendation,
                      })
                    }
                    className="flex min-h-[44px] w-full cursor-pointer items-center justify-between gap-3 py-2.5 text-left text-xs hover:opacity-90"
                  >
                    <div className="min-w-0">
                      <div className="truncate font-medium">{chk.title}</div>
                      <div className="truncate" style={{ color: "var(--text-muted)" }}>
                        Observed: {chk.observed_value}
                      </div>
                    </div>
                    <StatusBadge status={chk.status} />
                  </button>
                ))}
              </div>
            )}
          </section>

        <section className="surface-card flex h-full flex-col p-4">
          <h2 className="text-sm font-semibold">Collector Health</h2>
          <div className="mt-3 grid flex-1 grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-1 xl:grid-cols-2">
            {overview.collectors.length === 0 ? (
              <p className="text-xs" style={{ color: "var(--text-muted)" }}>
                Run Scan to initialize collectors.
              </p>
            ) : (
              overview.collectors.map((c) => {
                const meta = COLLECTOR_META[c.name] ?? { label: c.name, tab: "overview" };
                return (
                  <button
                    key={c.name}
                    type="button"
                    onClick={() => onNavigate(meta.tab)}
                    className="inset-box flex min-h-[54px] cursor-pointer items-center justify-between gap-2 px-3 py-2 text-left text-xs transition-colors hover:border-[#4589ff]"
                  >
                    <div className="min-w-0">
                      <div className="truncate font-medium">{meta.label}</div>
                      <div className="truncate font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                        {c.message ?? "Ready"}
                      </div>
                    </div>
                    <span
                      className="h-2.5 w-2.5 shrink-0 rounded-full"
                      title={c.status}
                      style={{
                        background:
                          c.status === "ok"
                            ? "var(--status-secure-bar)"
                            : "var(--status-warning-bar)",
                      }}
                    />
                  </button>
                );
              })
            )}
          </div>
        </section>
      </div>

      <div className="grid items-stretch gap-4 lg:grid-cols-3">
        <section className="surface-card flex h-full flex-col justify-between p-4 lg:col-span-2">
          <h2 className="text-sm font-semibold">Quick Actions</h2>
          <div className="mt-3 grid flex-1 grid-cols-1 gap-2.5 sm:grid-cols-2">
            {[
              {
                tab: "deep_clean",
                title: "Windows Deep Cache Cleaner",
                desc: "Bersihkan Temp, Windows Update, browser, & project cache.",
                Icon: Trash2,
              },
              {
                tab: "win_debloat",
                title: "Win Debloat & Presets",
                desc: "Kebijakan AI/Telemetry, Appx cleanup, & Undo backup.",
                Icon: SlidersHorizontal,
              },
              {
                tab: "firewall",
                title: "Firewall Controls",
                desc: "Audit profil, rule aktif, & blokir aplikasi reversible.",
                Icon: Flame,
              },
              {
                tab: "reports",
                title: "Export Local Reports",
                desc: "Ekspor snapshot JSON, CSV, atau HTML secara offline.",
                Icon: FileText,
              },
            ].map(({ tab, title, Icon }) => (
              <button
                key={tab}
                type="button"
                onClick={() => onNavigate(tab)}
                className="inset-box group flex min-h-[52px] cursor-pointer items-center justify-between gap-3 px-3.5 py-2.5 text-left transition-colors hover:border-[#4589ff]"
              >
                <div className="flex min-w-0 items-center gap-2.5">
                  <Icon className="h-4 w-4 shrink-0" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
                  <span className="truncate text-xs font-semibold">{title}</span>
                </div>
                <ArrowRight className="h-3.5 w-3.5 shrink-0 opacity-60 group-hover:opacity-100" aria-hidden="true" />
              </button>
            ))}
          </div>
        </section>

        <section className="surface-card flex h-full flex-col justify-between p-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">Local Drives</h2>
            <button
              type="button"
              onClick={() => onNavigate("deep_clean")}
              className="text-xs font-medium hover:underline"
              style={{ color: "var(--accent-text)" }}
            >
              Deep Clean
            </button>
          </div>
          {storageStats.drives.length === 0 ? (
            <p className="mt-3 text-xs" style={{ color: "var(--text-muted)" }}>
              No mounted drives detected.
            </p>
          ) : (
            <div className="mt-3 flex flex-1 flex-col justify-center gap-2.5">
              {storageStats.drives.map((d) => {
                const used = Math.max(0, d.total_bytes - d.free_bytes);
                const usedPct = d.total_bytes > 0 ? Math.round((used / d.total_bytes) * 100) : 0;
                return (
                  <div key={d.letter} className="inset-box space-y-1.5 p-2.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-semibold">
                        {d.letter.replace("\\", "")} {d.label ? `(${d.label})` : ""}
                      </span>
                      <span className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                        {formatGB(d.free_bytes)} free ({usedPct}% used)
                      </span>
                    </div>
                    <div
                      className="h-1.5 w-full overflow-hidden"
                      style={{ background: "var(--bg-surface)" }}
                    >
                      <div
                        className="h-full"
                        style={{
                          width: `${usedPct}%`,
                          background:
                            usedPct > 85 ? "var(--status-critical-bar)" : "var(--accent)",
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      <section className="surface-card p-4">
        <h2 className="text-sm font-semibold">Recent System Changes</h2>
        {logs.length === 0 ? (
          <p className="mt-3 text-xs" style={{ color: "var(--text-muted)" }}>
            No recent ConsentStore or audit events.
          </p>
        ) : (
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {logs.slice(0, 4).map((log) => {
              const actionMeta = formatAuditAction(log.action);
              return (
                <div key={log.id} className="inset-box px-3 py-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-medium">{log.display_name}</span>
                    <span className="shrink-0 font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                      {new Date(log.created_at).toLocaleTimeString("id-ID", {
                        hour: "2-digit",
                        minute: "2-digit",
                      })}
                    </span>
                  </div>
                  <div className="mt-1 flex items-center justify-between gap-2 text-xs" style={{ color: "var(--text-muted)" }}>
                    <span>{actionMeta.label}</span>
                    <span className="font-mono">{log.capability}</span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
