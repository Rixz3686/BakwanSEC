import { useEffect, useMemo, useState } from "react";
import { AppWindow, Clock, Search, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { LeaseModal } from "../components/LeaseModal";
import { StatusBadge } from "../components/StatusBadge";
import { formatAuditAction, formatCapability, formatTimeRemaining } from "../lib/format";
import type {
  AppPermission,
  AuditLog,
  PermissionLease,
  RevokeMode,
} from "../types/permission";
import type { RevokeResult } from "../types/security";

interface DashboardProps {
  permissions: AppPermission[];
  leases: PermissionLease[];
  logs: AuditLog[];
  defaultTtlMinutes: number;
  loading: boolean;
  error: string | null;
  onRevokeNow: (id: number) => Promise<RevokeResult | void>;
  onToggleTrust: (id: number, trusted: boolean) => Promise<void>;
  onCreateLease: (id: number, mode: RevokeMode, minutes: number) => Promise<void>;
  onCancelLease: (leaseId: number) => Promise<void>;
}

type StatusFilter = "all" | "allow" | "deny" | "orphaned" | "trusted";

interface AppGroup {
  key: string;
  displayName: string;
  appIdentifier: string;
  appType: string;
  isTrusted: boolean;
  permissions: AppPermission[];
}

export function Dashboard({
  permissions,
  leases,
  logs,
  defaultTtlMinutes,
  loading,
  error,
  onRevokeNow,
  onToggleTrust,
  onCreateLease,
  onCancelLease,
}: DashboardProps) {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all");
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [leaseTarget, setLeaseTarget] = useState<AppPermission | null>(null);
  const [busyPermId, setBusyPermId] = useState<number | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [revokeNote, setRevokeNote] = useState<string | null>(null);

  const leaseByPermId = useMemo(() => {
    const map = new Map<number, PermissionLease>();
    for (const l of leases) map.set(l.app_permission_id, l);
    return map;
  }, [leases]);

  const appGroups = useMemo(() => {
    const map = new Map<string, AppGroup>();
    for (const p of permissions) {
      const key = p.app_identifier || p.display_name;
      const existing = map.get(key);
      if (existing) {
        existing.permissions.push(p);
        if (p.is_trusted) existing.isTrusted = true;
      } else {
        map.set(key, {
          key,
          displayName: p.display_name || p.app_identifier,
          appIdentifier: p.app_identifier,
          appType: p.app_type,
          isTrusted: p.is_trusted,
          permissions: [p],
        });
      }
    }
    return Array.from(map.values()).sort((a, b) => a.displayName.localeCompare(b.displayName));
  }, [permissions]);

  const filteredApps = useMemo(() => {
    const q = query.trim().toLowerCase();
    return appGroups.filter((g) => {
      if (statusFilter === "trusted" && !g.isTrusted) return false;
      if (
        statusFilter !== "all" &&
        statusFilter !== "trusted" &&
        !g.permissions.some((p) => p.current_status === statusFilter)
      ) {
        return false;
      }
      if (!q) return true;
      return (
        g.displayName.toLowerCase().includes(q) ||
        g.appIdentifier.toLowerCase().includes(q) ||
        g.permissions.some(
          (p) =>
            p.capability.toLowerCase().includes(q) ||
            formatCapability(p.capability).toLowerCase().includes(q),
        )
      );
    });
  }, [appGroups, query, statusFilter]);

  useEffect(() => {
    if (filteredApps.length === 0) {
      setSelectedKey(null);
      return;
    }
    if (!selectedKey || !filteredApps.some((a) => a.key === selectedKey)) {
      setSelectedKey(filteredApps[0].key);
    }
  }, [filteredApps, selectedKey]);

  const selectedApp = useMemo(
    () => filteredApps.find((a) => a.key === selectedKey) ?? null,
    [filteredApps, selectedKey],
  );

  const selectedLogs = useMemo(() => {
    if (!selectedApp) return [];
    return logs
      .filter((l) => l.app_identifier === selectedApp.appIdentifier)
      .slice(0, 12);
  }, [logs, selectedApp]);

  const runPermAction = async (permId: number, fn: () => Promise<RevokeResult | void>) => {
    setBusyPermId(permId);
    setActionError(null);
    try {
      const res = await fn();
      if (res && typeof res === "object" && "note" in res) {
        setRevokeNote(res.note);
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyPermId(null);
    }
  };

  if (loading) {
    return <div className="h-72 animate-pulse surface-card" />;
  }

  if (error) {
    return (
      <div className="surface-card p-4 text-sm" style={{ color: "var(--status-critical-text)" }}>
        {error}
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter applications"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as StatusFilter)}
            className="inset-box h-[30px] cursor-pointer px-3 text-xs font-medium focus:outline-none"
          >
            <option value="all">All Apps ({appGroups.length})</option>
            <option value="allow">Allowed</option>
            <option value="deny">Denied</option>
            <option value="orphaned">Orphaned</option>
            <option value="trusted">Trusted</option>
          </select>
        </div>

        <div className="relative">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
            style={{ color: "var(--text-muted)" }}
            aria-hidden="true"
          />
          <input
            type="text"
            aria-label="Search apps or capabilities"
            placeholder="Search apps or capabilities..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="pill-input w-64 pl-8 pr-3 text-xs focus:outline-none"
          />
        </div>
      </div>

      {actionError && (
        <div
          className="rounded-[8px] p-3 text-xs"
          style={{ background: "var(--status-critical-bg)", color: "var(--status-critical-text)" }}
        >
          {actionError}
        </div>
      )}

      {revokeNote && (
        <div
          className="flex items-center justify-between gap-3 rounded-[8px] p-3 text-xs"
          style={{ background: "var(--status-secure-bg)", color: "var(--status-secure-text)" }}
        >
          <span>{revokeNote}</span>
          <button
            type="button"
            onClick={() => setRevokeNote(null)}
            className="cursor-pointer opacity-80 hover:opacity-100"
            aria-label="Dismiss status message"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      )}

      <div className="master-detail grid min-h-0 flex-1 grid-cols-1 lg:grid-cols-12">
        <div
          className="lg:col-span-5 min-h-0 overflow-y-auto border-b lg:border-b-0 lg:border-r"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          {filteredApps.length === 0 ? (
            <div className="p-6 text-center text-xs" style={{ color: "var(--text-muted)" }}>
              No applications match this filter.
            </div>
          ) : (
            <div className="space-y-0.5 p-2">
              {filteredApps.map((app) => {
                const active = app.key === selectedApp?.key;
                const hasAllow = app.permissions.some((p) => p.current_status === "allow");
                const hasOrphan = app.permissions.some((p) => p.current_status === "orphaned");
                const dotColor = hasOrphan
                  ? "var(--status-warning-bar)"
                  : hasAllow
                    ? "var(--status-secure-bar)"
                    : "var(--status-unknown-bar)";

                return (
                  <button
                    key={app.key}
                    type="button"
                    onClick={() => setSelectedKey(app.key)}
                    className="flex h-[40px] w-full cursor-pointer items-center gap-3 rounded-[8px] px-2.5 text-left transition-colors"
                    style={{
                      background: active ? "var(--bg-row-selected)" : "transparent",
                    }}
                  >
                    <span
                      className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[7px]"
                      style={{ background: "var(--bg-interactive)", color: "var(--text-secondary)" }}
                    >
                      <AppWindow className="h-4 w-4" aria-hidden="true" />
                    </span>
                    <span className="min-w-0 flex-1 truncate text-[13px] font-medium" style={{ color: "var(--text-primary)" }}>
                      {app.displayName}
                    </span>
                    <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: dotColor }} />
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="lg:col-span-7 min-h-0 overflow-y-auto p-6">
          {!selectedApp ? (
            <div className="flex h-full items-center justify-center text-xs" style={{ color: "var(--text-muted)" }}>
              Select an application to inspect ConsentStore permissions and auto-revoke leases.
            </div>
          ) : (
            <div className="space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex min-w-0 items-start gap-3.5">
                  <span
                    className="flex h-10 w-10 shrink-0 items-center justify-center rounded-[10px]"
                    style={{ background: "var(--bg-interactive)", color: "var(--accent-text)" }}
                  >
                    <AppWindow className="h-5 w-5" aria-hidden="true" />
                  </span>
                  <div className="min-w-0">
                    <h2 className="truncate text-[18px] font-bold leading-snug" title={`${selectedApp.appIdentifier} (${selectedApp.appType})`}>
                      {selectedApp.displayName}
                    </h2>
                  </div>
                </div>

                <button
                  type="button"
                  disabled={busyPermId === selectedApp.permissions[0]?.id}
                  onClick={() => {
                    const primary = selectedApp.permissions[0];
                    if (primary) {
                      runPermAction(primary.id, () => onToggleTrust(primary.id, !selectedApp.isTrusted));
                    }
                  }}
                  className="btn-secondary inline-flex h-[30px] cursor-pointer items-center gap-1.5 px-3 text-xs font-medium disabled:opacity-50"
                >
                  {selectedApp.isTrusted ? (
                    <>
                      <ShieldCheck className="h-3.5 w-3.5" style={{ color: "var(--status-secure-text)" }} aria-hidden="true" />
                      <span>Trusted</span>
                    </>
                  ) : (
                    <>
                      <ShieldAlert className="h-3.5 w-3.5" style={{ color: "var(--status-warning-text)" }} aria-hidden="true" />
                      <span>Mark Trusted</span>
                    </>
                  )}
                </button>
              </div>

              <div className="space-y-2">
                <div className="text-[13px] font-semibold">Permissions</div>
                <div className="surface-card divide-y">
                  {selectedApp.permissions.map((perm) => {
                    const lease = leaseByPermId.get(perm.id);
                    const busy = busyPermId === perm.id;
                    return (
                      <div key={perm.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs">
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-medium text-[13px]">{formatCapability(perm.capability)}</span>
                            <StatusBadge status={perm.current_status} />
                            <span className="rounded px-1.5 py-0.5 font-mono text-xs uppercase" style={{ background: "var(--bg-interactive)", color: "var(--text-muted)" }}>
                              {perm.registry_hive}
                            </span>
                          </div>
                          {lease && (
                            <div className="flex items-center gap-1.5 font-mono text-xs" style={{ color: "var(--accent-text)" }}>
                              <Clock className="h-3 w-3 shrink-0" aria-hidden="true" />
                              <span>
                                {lease.revoke_mode === "ttl" && lease.expires_at
                                  ? `Auto-revoke in ${formatTimeRemaining(lease.expires_at)}`
                                  : `On exit (${lease.process_name ?? "process"})`}
                              </span>
                            </div>
                          )}
                        </div>

                        <div className="flex shrink-0 items-center gap-2">
                          {lease ? (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => runPermAction(perm.id, () => onCancelLease(lease.id))}
                              className="btn-secondary inline-flex h-[28px] cursor-pointer items-center gap-1 px-2.5 text-xs disabled:opacity-50"
                            >
                              <X className="h-3 w-3" aria-hidden="true" />
                              <span>Cancel Lease</span>
                            </button>
                          ) : (
                            perm.current_status === "allow" && (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => setLeaseTarget(perm)}
                                className="btn-secondary inline-flex h-[28px] cursor-pointer items-center gap-1 px-2.5 text-xs disabled:opacity-50"
                              >
                                <Clock className="h-3 w-3" aria-hidden="true" />
                                <span>Auto-Revoke</span>
                              </button>
                            )
                          )}

                          {perm.current_status === "allow" && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => runPermAction(perm.id, () => onRevokeNow(perm.id))}
                              className="btn-primary h-[28px] cursor-pointer px-3 text-xs disabled:opacity-50"
                            >
                              Revoke
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="space-y-2">
                <div className="text-[13px] font-semibold">Recent Activity</div>
                <div className="surface-card divide-y">
                  {selectedLogs.length === 0 ? (
                    <div className="p-4 text-xs" style={{ color: "var(--text-muted)" }}>
                      No recent ConsentStore events recorded for this application.
                    </div>
                  ) : (
                    selectedLogs.map((log) => {
                      const meta = formatAuditAction(log.action);
                      return (
                        <div key={log.id} className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs">
                          <div className="min-w-0">
                            <span className="font-medium" style={{ color: "var(--accent-text)" }}>
                              {meta.label}
                            </span>
                            <span className="ml-2" style={{ color: "var(--text-secondary)" }}>
                              {formatCapability(log.capability)}
                            </span>
                          </div>
                          <span className="shrink-0 font-mono text-xs tabular-nums" style={{ color: "var(--text-muted)" }}>
                            {new Date(log.created_at).toLocaleTimeString()}
                          </span>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {leaseTarget && (
        <LeaseModal
          permission={leaseTarget}
          defaultMinutes={defaultTtlMinutes}
          onClose={() => setLeaseTarget(null)}
          onConfirm={(mode, minutes) => onCreateLease(leaseTarget.id, mode, minutes)}
        />
      )}
    </div>
  );
}
