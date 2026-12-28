import { useDeferredValue, useEffect, useMemo, useState } from "react";
import { RefreshCw, Search, Shield, ShieldAlert, Trash2 } from "lucide-react";
import type { RemediationPreview } from "../components/RemediationModal";
import { StatusBadge } from "../components/StatusBadge";
import {
  applyManagedFirewallRule,
  deleteFirewallRule,
  getFirewallSnapshot,
  listManagedFirewallRules,
  rollbackManagedFirewallRule,
  setFirewallRuleEnabled,
} from "../lib/tauri";
import type { FirewallRule, FirewallSnapshot, ManagedFirewallRule } from "../types/security";

interface FirewallProps {
  onRequestRemediation: (preview: RemediationPreview) => void;
}

type FirewallTab = "rules" | "managed" | "profiles";
type RuleFilter = "all" | "enabled" | "disabled" | "allow" | "block" | "in" | "out";

export function Firewall({ onRequestRemediation }: FirewallProps) {
  const [snap, setSnap] = useState<FirewallSnapshot | null>(null);
  const [managed, setManaged] = useState<ManagedFirewallRule[]>([]);
  const [activeTab, setActiveTab] = useState<FirewallTab>("rules");
  const [ruleFilter, setRuleFilter] = useState<RuleFilter>("all");
  const [showAllRules, setShowAllRules] = useState(false);
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [ruleName, setRuleName] = useState("");
  const [appPath, setAppPath] = useState("");
  const [direction, setDirection] = useState<"out" | "in">("out");
  const [actionError, setActionError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    Promise.all([getFirewallSnapshot(), listManagedFirewallRules()])
      .then(([snapData, managedData]) => {
        setSnap(snapData);
        setManaged(managedData);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  const filteredRules = useMemo(() => {
    if (!snap) return [];
    const q = deferredQuery.trim().toLowerCase();
    return snap.rules.filter((r) => {
      if (ruleFilter === "enabled" && !r.enabled) return false;
      if (ruleFilter === "disabled" && r.enabled) return false;
      if (ruleFilter === "allow" && !r.action.toLowerCase().includes("allow")) return false;
      if (ruleFilter === "block" && !r.action.toLowerCase().includes("block")) return false;
      if (ruleFilter === "in" && !r.direction.toLowerCase().startsWith("in")) return false;
      if (ruleFilter === "out" && !r.direction.toLowerCase().startsWith("out")) return false;
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.app_path.toLowerCase().includes(q) ||
        r.local_port.toLowerCase().includes(q)
      );
    });
  }, [snap, deferredQuery, ruleFilter]);

  const handleToggleRule = (rule: FirewallRule) => {
    const nextEnabled = !rule.enabled;
    onRequestRemediation({
      title: `${nextEnabled ? "Enable" : "Disable"} Firewall Rule`,
      targetResource: rule.name,
      stateBefore: `Rule '${rule.name}' (${rule.direction} ${rule.action}) is currently ${rule.enabled ? "Enabled" : "Disabled"}.`,
      stateAfter: `netsh advfirewall rule '${rule.name}' set to ${nextEnabled ? "enable=yes" : "enable=no"}.`,
      sideEffects: nextEnabled
        ? "Traffic matching this rule will be processed again."
        : "This firewall rule will stop enforcing until re-enabled.",
      requiredPrivilege: "Administrator (UAC elevated)",
      rollbackPlan: `Click ${nextEnabled ? "Disable" : "Enable"} on this rule to revert.`,
      onApprove: async () => {
        await setFirewallRuleEnabled(rule.name, nextEnabled);
        load();
      },
    });
  };

  const handleDeleteRule = (rule: FirewallRule) => {
    onRequestRemediation({
      title: "Delete Firewall Rule",
      targetResource: rule.name,
      stateBefore: `Rule '${rule.name}' (${rule.direction} ${rule.action}) exists in Windows Firewall.`,
      stateAfter: "Rule permanently removed from Windows Firewall.",
      sideEffects: "Windows or third-party apps may need to recreate this rule if required.",
      requiredPrivilege: "Administrator (UAC elevated)",
      rollbackPlan: "Recreate the rule via Managed Blocks or Windows Defender Firewall.",
      onApprove: async () => {
        await deleteFirewallRule(rule.name);
        load();
      },
    });
  };

  const openApproval = () => {
    setActionError(null);
    const fullName = ruleName.startsWith("BakwanSEC-") ? ruleName : `BakwanSEC-${ruleName}`;
    onRequestRemediation({
      title: `Create Firewall Block Rule (${direction.toUpperCase()})`,
      targetResource: `${fullName} -> ${appPath}`,
      stateBefore: "No BakwanSEC block rule present for this executable.",
      stateAfter: `netsh advfirewall block rule '${fullName}' enabled (${direction}).`,
      sideEffects: "Blocks network traffic for the specified executable in the chosen direction.",
      requiredPrivilege: "Administrator (UAC elevated)",
      rollbackPlan: "Click Rollback in Managed Rules to delete the netsh rule and mark rolled_back.",
      onApprove: async () => {
        await applyManagedFirewallRule(ruleName, appPath, direction);
        setRuleName("");
        setAppPath("");
        load();
      },
    });
  };

  if (loading) {
    return <div className="h-72 animate-pulse surface-card" />;
  }

  if (error || !snap) {
    return (
      <div className="surface-card p-4 text-sm" style={{ color: "var(--status-critical-text)" }}>
        {error ?? "Failed to read firewall snapshot."}
      </div>
    );
  }

  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-4">
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3">
        <div className="segmented-track" role="tablist" aria-label="Firewall sections">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "rules"}
            onClick={() => setActiveTab("rules")}
            className={`segmented-btn ${activeTab === "rules" ? "segmented-btn-active" : ""}`}
          >
            Rules ({snap.rules.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "managed"}
            onClick={() => setActiveTab("managed")}
            className={`segmented-btn ${activeTab === "managed" ? "segmented-btn-active" : ""}`}
          >
            Managed Blocks ({managed.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "profiles"}
            onClick={() => setActiveTab("profiles")}
            className={`segmented-btn ${activeTab === "profiles" ? "segmented-btn-active" : ""}`}
          >
            Profiles ({snap.profiles.length})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="hidden items-center gap-3 text-xs sm:flex">
            {snap.profiles.map((p) => {
              const color =
                p.enabled === true
                  ? "var(--status-secure-bar)"
                  : p.enabled === false
                    ? "var(--status-critical-bar)"
                    : "var(--status-unknown-bar)";
              return (
                <span key={p.name} className="inline-flex items-center gap-1.5" style={{ color: "var(--text-secondary)" }}>
                  <span className="h-2 w-2 rounded-full" style={{ background: color }} />
                  <span>{p.name}</span>
                </span>
              );
            })}
          </div>

          {activeTab === "rules" && (
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
                  style={{ color: "var(--text-muted)" }}
                  aria-hidden="true"
                />
                <input
                  type="text"
                  aria-label="Search firewall rules"
                  placeholder="Search rules, ports, or paths..."
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  className="pill-input w-56 pl-8 pr-3 text-xs focus:outline-none"
                />
              </div>
              <button
                type="button"
                onClick={load}
                className="btn-secondary inline-flex h-[32px] cursor-pointer items-center gap-1.5 rounded-full px-3 text-xs font-medium"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Refresh</span>
              </button>
            </div>
          )}
        </div>
      </div>

      {activeTab === "rules" && (
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-1.5">
            {(
              [
                ["all", "All"],
                ["enabled", "Enabled"],
                ["disabled", "Disabled"],
                ["allow", "Allow"],
                ["block", "Block"],
                ["in", "Inbound"],
                ["out", "Outbound"],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setRuleFilter(key)}
                className={`h-[28px] cursor-pointer px-2.5 text-xs font-medium ${
                  ruleFilter === key ? "btn-primary" : "btn-secondary"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <span className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>
            Showing {showAllRules ? filteredRules.length : Math.min(filteredRules.length, 300)} of {filteredRules.length}
          </span>
        </div>
      )}

      {activeTab === "rules" && (
        <div className="table-shell min-h-0 flex-1">
          <table className="w-full table-fixed text-left text-[13px]">
            <thead>
              <tr>
                <th className="w-[40%] px-4 py-2.5">Rule</th>
                <th className="w-[10%] px-3 py-2.5">Dir</th>
                <th className="w-[14%] px-3 py-2.5">Action</th>
                <th className="w-[16%] px-3 py-2.5">Protocol / Port</th>
                <th className="w-[20%] px-3 py-2.5 text-right">Controls</th>
              </tr>
            </thead>
            <tbody>
              {(showAllRules ? filteredRules : filteredRules.slice(0, 300)).map((r, idx) => (
                <tr key={`${r.name}-${idx}`}>
                  <td className="px-4 py-2">
                    <div
                      className="truncate font-medium"
                      style={{ color: "var(--text-primary)" }}
                      title={r.app_path || r.name}
                    >
                      {r.name}
                    </div>
                  </td>
                  <td className="px-3 py-2 text-xs whitespace-nowrap" style={{ color: "var(--text-secondary)" }}>
                    {r.direction}
                  </td>
                  <td className="px-3 py-2 text-xs whitespace-nowrap">
                    <span
                      style={{
                        color:
                          r.action.toLowerCase().includes("block")
                            ? "var(--status-critical-text)"
                            : "var(--status-secure-text)",
                      }}
                    >
                      {r.action}
                    </span>
                    {!r.enabled && (
                      <span className="ml-1.5" style={{ color: "var(--text-muted)" }}>
                        (Disabled)
                      </span>
                    )}
                  </td>
                  <td
                    className="truncate px-3 py-2 font-mono text-xs tabular-nums whitespace-nowrap"
                    style={{ color: "var(--text-secondary)" }}
                    title={`${r.protocol}:${r.local_port}`}
                  >
                    {r.protocol}:{r.local_port}
                  </td>
                  <td className="px-3 py-2 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handleToggleRule(r)}
                        className="btn-secondary h-[26px] cursor-pointer px-2 text-xs"
                      >
                        {r.enabled ? "Disable" : "Enable"}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDeleteRule(r)}
                        className="btn-danger inline-flex h-[26px] cursor-pointer items-center px-2 text-xs"
                        title="Delete rule"
                        aria-label={`Delete ${r.name}`}
                      >
                        <Trash2 className="h-3 w-3" aria-hidden="true" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!showAllRules && filteredRules.length > 300 && (
            <div className="flex justify-center p-3">
              <button
                type="button"
                onClick={() => setShowAllRules(true)}
                className="btn-secondary h-[30px] cursor-pointer px-4 text-xs font-medium"
              >
                Show all {filteredRules.length} rules
              </button>
            </div>
          )}
        </div>
      )}

      {activeTab === "managed" && (
        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto">
          <section className="surface-card space-y-3 p-5">
            <div>
              <h2 className="text-[14px] font-semibold">Managed Block Rule (Preview & Approval)</h2>
            </div>

            <div className="grid gap-2.5 sm:grid-cols-4">
              <input
                type="text"
                aria-label="Rule name"
                placeholder="Rule name (e.g. BlockTelemetry)"
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
                className="inset-box h-[34px] px-3 text-xs focus:outline-none"
              />
              <input
                type="text"
                aria-label="Executable path"
                placeholder="C:\Path\To\app.exe"
                value={appPath}
                onChange={(e) => setAppPath(e.target.value)}
                className="inset-box h-[34px] px-3 font-mono text-xs focus:outline-none sm:col-span-2"
              />
              <div className="flex gap-2">
                <select
                  aria-label="Direction"
                  value={direction}
                  onChange={(e) => setDirection(e.target.value as "in" | "out")}
                  className="inset-box h-[34px] px-2 text-xs focus:outline-none"
                >
                  <option value="out">Outbound</option>
                  <option value="in">Inbound</option>
                </select>
                <button
                  type="button"
                  onClick={openApproval}
                  disabled={!ruleName.trim() || !appPath.trim()}
                  className="btn-primary h-[34px] flex-1 cursor-pointer px-3 text-xs disabled:cursor-not-allowed disabled:opacity-50"
                >
                  Preview
                </button>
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
          </section>

          <section className="surface-card divide-y">
            {managed.length === 0 ? (
              <div className="p-6 text-center text-xs" style={{ color: "var(--text-muted)" }}>
                No managed BakwanSEC firewall rules created yet.
              </div>
            ) : (
              managed.map((m) => (
                <div key={m.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <ShieldAlert className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--status-critical-text)" }} aria-hidden="true" />
                      <span className="font-semibold">{m.rule_name}</span>
                      <span className="rounded px-1.5 py-0.5 text-xs" style={{ background: "var(--bg-interactive)", color: "var(--text-secondary)" }}>
                        {m.direction}
                      </span>
                    </div>
                    <div className="mt-1 truncate font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                      {m.app_path}
                    </div>
                  </div>
                  {m.status === "active" ? (
                    <button
                      type="button"
                      onClick={async () => {
                        setActionError(null);
                        try {
                          await rollbackManagedFirewallRule(m.id);
                          load();
                        } catch (err) {
                          setActionError(err instanceof Error ? err.message : String(err));
                        }
                      }}
                      className="btn-secondary h-[30px] cursor-pointer px-3 text-xs font-medium"
                    >
                      Rollback
                    </button>
                  ) : (
                    <StatusBadge status="resolved" />
                  )}
                </div>
              ))
            )}
          </section>
        </div>
      )}

      {activeTab === "profiles" && (
        <div className="grid min-h-0 flex-1 grid-cols-1 content-start gap-4 overflow-y-auto sm:grid-cols-3">
          {snap.profiles.map((p) => (
            <div key={p.name} className="surface-card flex flex-col justify-between gap-4 p-5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <Shield className="h-4 w-4" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
                  <span className="text-sm font-semibold">{p.name} Profile</span>
                </div>
                <StatusBadge
                  status={p.enabled === true ? "secure" : p.enabled === false ? "critical" : "unknown"}
                />
              </div>
              <p className="text-xs leading-relaxed" style={{ color: "var(--text-muted)" }}>
                {p.enabled === true
                  ? `Windows Defender Firewall is actively filtering ${p.name.toLowerCase()} network traffic.`
                  : p.enabled === false
                    ? `${p.name} firewall profile is disabled and requires attention.`
                    : `Unable to read ${p.name} profile status in the current context.`}
              </p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
