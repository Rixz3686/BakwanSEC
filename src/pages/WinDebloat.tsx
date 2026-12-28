import { useCallback, useEffect, useMemo, useState } from "react";
import { Play, RefreshCw, RotateCcw, ShieldAlert } from "lucide-react";
import type { RemediationPreview } from "../components/RemediationModal";
import { StatusBadge } from "../components/StatusBadge";
import {
  applyDebloatTweaks,
  getDebloatSnapshot,
  revertLastDebloatBackup,
} from "../lib/tauri";
import type { DebloatRunResult, DebloatSnapshot } from "../types/maintenance";

interface WinDebloatProps {
  isAdmin: boolean;
  onRequestRemediation: (preview: RemediationPreview) => void;
  onToast: (msg: string) => void;
}

export function WinDebloat({ isAdmin, onRequestRemediation, onToast }: WinDebloatProps) {
  const [snap, setSnap] = useState<DebloatSnapshot | null>(null);
  const [selected, setSelected] = useState<string[]>([]);
  const [category, setCategory] = useState<string>("All");
  const [query, setQuery] = useState("");
  const [runningDry, setRunningDry] = useState(false);
  const [lastResult, setLastResult] = useState<DebloatRunResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    setLoading(true);
    getDebloatSnapshot()
      .then((data) => {
        setSnap(data);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const categories = useMemo(() => {
    if (!snap) return ["All"];
    const set = new Set(snap.tweaks.map((t) => t.category));
    return ["All", ...Array.from(set)];
  }, [snap]);

  const filteredTweaks = useMemo(() => {
    if (!snap) return [];
    const q = query.trim().toLowerCase();
    return snap.tweaks.filter((t) => {
      if (category !== "All" && t.category !== category) return false;
      if (!q) return true;
      return (
        t.name.toLowerCase().includes(q) ||
        t.id.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q)
      );
    });
  }, [snap, category, query]);

  const toggleTweak = (id: string) => {
    setSelected((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  };

  const handleDryRun = async () => {
    if (selected.length === 0) return;
    setRunningDry(true);
    try {
      const res = await applyDebloatTweaks(selected, true);
      setLastResult(res);
      onToast(`Dry run simulated ${res.applied_count} tweaks.`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setRunningDry(false);
    }
  };

  const handleApplyLive = () => {
    if (selected.length === 0 || !snap) return;
    const chosen = snap.tweaks.filter((t) => selected.includes(t.id));
    const needsAdmin = chosen.some((t) => t.requires_admin);
    const hasIrreversible = chosen.some((t) => !t.reversible);

    onRequestRemediation({
      title: `Apply ${chosen.length} Win Debloat Tweaks (Live)`,
      targetResource: chosen.map((t) => t.id).join(", "),
      stateBefore: `${chosen.filter((t) => t.applied).length}/${chosen.length} already applied`,
      stateAfter: "Applies selected registry policies, service states, tasks, or Appx removals.",
      sideEffects: hasIrreversible
        ? "Includes Appx removal (safe-appx / xbox / widgets) which requires Microsoft Store to reinstall."
        : "Registry, service, and scheduled task changes are snapshotted to backup JSON first.",
      requiredPrivilege: needsAdmin
        ? isAdmin
          ? "Administrator (Active)"
          : "Administrator required for HKLM/service/DISM tweaks"
        : "Standard User",
      rollbackPlan:
        "Use 'Undo Last Backup' to restore snapshotted registry values, service StartTypes, and scheduled tasks.",
      onApprove: async () => {
        const res = await applyDebloatTweaks(selected, false);
        setLastResult(res);
        onToast(
          `Applied ${res.applied_count} tweaks${res.warning_count > 0 ? ` (${res.warning_count} warnings)` : ""}.`,
        );
        load();
      },
    });
  };

  const handleUndoLast = () => {
    if (!snap || snap.backups.length === 0) return;
    const latest = snap.backups[0];
    onRequestRemediation({
      title: "Revert Last Debloat Backup",
      targetResource: latest.filename,
      stateBefore: `Backup recorded at ${latest.created_at} (${latest.entry_count} entries)`,
      stateAfter: "Restores previous registry DWORDs/deletes added policies, restores services and tasks.",
      sideEffects: "Previously removed Appx packages are not auto-reinstalled and must be fetched from Store if needed.",
      requiredPrivilege: isAdmin ? "Administrator (Active)" : "Administrator for HKLM/service entries",
      rollbackPlan: "Re-apply desired tweaks or presets from Win Debloat.",
      onApprove: async () => {
        const res = await revertLastDebloatBackup();
        setLastResult(res);
        onToast(`Reverted ${res.applied_count} entries from ${latest.filename}.`);
        load();
      },
    });
  };

  if (loading && !snap) {
    return <div className="h-64 animate-pulse rounded-xl surface-card" />;
  }

  if (error || !snap) {
    return (
      <div className="surface-card p-4 text-sm" style={{ color: "var(--status-critical-text)" }}>
        {error ?? "Failed to load Win Debloat snapshot."}
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="surface-card p-4">
          <div className="text-xs" style={{ color: "var(--text-muted)" }}>
            Active Processes
          </div>
          <div className="mt-1 font-mono text-lg font-semibold">{snap.process_count}</div>
        </div>
        <div className="surface-card p-4">
          <div className="text-xs" style={{ color: "var(--text-muted)" }}>
            Running Services
          </div>
          <div className="mt-1 font-mono text-lg font-semibold">{snap.running_services}</div>
        </div>
        <div className="surface-card p-4">
          <div className="text-xs" style={{ color: "var(--text-muted)" }}>
            SvcHost Threshold ({snap.total_ram_gb} GB RAM)
          </div>
          <div className="mt-1 font-mono text-xs font-semibold">
            {snap.svchost_current_kb.toLocaleString()} / {snap.svchost_target_kb.toLocaleString()} KB
          </div>
        </div>
        <div className="surface-card p-4">
          <div className="text-xs" style={{ color: "var(--text-muted)" }}>
            Saved Backups
          </div>
          <div className="mt-1 font-mono text-lg font-semibold">{snap.backups.length}</div>
        </div>
      </section>

      <section className="surface-card space-y-3 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold">Presets</h3>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={snap.backups.length === 0}
              onClick={handleUndoLast}
              className="btn-secondary flex min-h-[44px] cursor-pointer items-center gap-1.5 rounded-lg px-3 text-xs disabled:cursor-not-allowed disabled:opacity-50"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              Undo Last Backup
            </button>
            <button
              type="button"
              onClick={load}
              className="btn-secondary flex min-h-[44px] cursor-pointer items-center gap-1.5 rounded-lg px-3 text-xs"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              Refresh State
            </button>
          </div>
        </div>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {snap.presets.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => setSelected(p.tweak_ids)}
              className="inset-box min-h-[44px] cursor-pointer p-3 text-left transition-colors hover:border-amber-500/60"
            >
              <div className="text-xs font-semibold" style={{ color: "var(--accent-text)" }}>
                {p.name} ({p.tweak_ids.length})
              </div>
              <div className="mt-1 text-xs" style={{ color: "var(--text-muted)" }}>
                {p.description}
              </div>
            </button>
          ))}
        </div>
      </section>

      <section className="surface-card space-y-4 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-2">
            {categories.map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategory(cat)}
                className={`min-h-[44px] cursor-pointer rounded-lg px-3 text-xs font-medium ${
                  category === cat ? "btn-primary" : "btn-secondary"
                }`}
              >
                {cat}
              </button>
            ))}
          </div>
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter tweaks..."
            className="inset-box min-h-[44px] w-full px-3 text-xs outline-none sm:w-64"
          />
        </div>

        <div className="table-shell overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border-subtle)", color: "var(--text-muted)" }}>
                <th className="p-3">Select</th>
                <th className="p-3">Tweak</th>
                <th className="p-3">Category</th>
                <th className="p-3">Risk</th>
                <th className="p-3">Current State</th>
              </tr>
            </thead>
            <tbody>
              {filteredTweaks.map((t) => {
                const checked = selected.includes(t.id);
                return (
                  <tr key={t.id} style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                    <td className="p-3">
                      <input
                        type="checkbox"
                        checked={checked}
                        aria-label={`Select ${t.name}`}
                        onChange={() => toggleTweak(t.id)}
                        className="h-4 w-4 cursor-pointer accent-amber-500"
                      />
                    </td>
                    <td className="p-3">
                      <div className="flex flex-wrap items-center gap-2 font-medium">
                        <span>{t.name}</span>
                        {t.requires_admin && (
                          <span
                            className="rounded px-1.5 py-0.5 font-mono text-xs"
                            style={{
                              background: "var(--bg-inset)",
                              color: isAdmin ? "var(--text-muted)" : "var(--status-warning-text)",
                            }}
                          >
                            ADMIN
                          </span>
                        )}
                        {!t.reversible && (
                          <span
                            className="rounded px-1.5 py-0.5 font-mono text-xs"
                            style={{
                              background: "var(--status-warning-bg)",
                              color: "var(--status-warning-text)",
                            }}
                          >
                            APPX
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 text-xs" style={{ color: "var(--text-muted)" }}>
                        {t.description}
                      </div>
                    </td>
                    <td className="p-3" style={{ color: "var(--text-secondary)" }}>
                      {t.category}
                    </td>
                    <td className="p-3">
                      <StatusBadge
                        status={t.risk === "Medium" ? "warning" : "secure"}
                        label={t.risk}
                      />
                    </td>
                    <td className="p-3">
                      <div className="flex flex-col gap-1">
                        <StatusBadge
                          status={t.applied ? "secure" : "not_applicable"}
                          label={t.applied ? "Applied" : "Pending"}
                        />
                        <span className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                          {t.current_state}
                        </span>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs" style={{ color: "var(--text-secondary)" }}>
            <span>Selected: {selected.length} tweaks</span>
            <button
              type="button"
              onClick={() => setSelected([])}
              className="btn-secondary min-h-[36px] cursor-pointer rounded px-2.5 text-xs"
            >
              Clear
            </button>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={selected.length === 0 || runningDry}
              onClick={handleDryRun}
              className="btn-secondary flex min-h-[44px] cursor-pointer items-center gap-1.5 rounded-lg px-4 text-xs font-medium disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              {runningDry ? "Simulating..." : "Dry Run"}
            </button>
            <button
              type="button"
              disabled={selected.length === 0}
              onClick={handleApplyLive}
              className="btn-primary flex min-h-[44px] cursor-pointer items-center gap-1.5 rounded-lg px-4 text-xs font-semibold disabled:cursor-not-allowed disabled:opacity-50"
            >
              <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
              Apply Selected (Live)
            </button>
          </div>
        </div>
      </section>

      {lastResult && (
        <section className="surface-card space-y-2 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold">
              {lastResult.dry_run ? "Dry Run Simulation" : "Execution Output"}
            </h3>
            <span className="font-mono text-xs" style={{ color: "var(--accent-text)" }}>
              Applied: {lastResult.applied_count} | Warnings: {lastResult.warning_count}
              {lastResult.backup_file ? ` | Backup: ${lastResult.backup_file}` : ""}
            </span>
          </div>
          <div className="inset-box max-h-60 overflow-y-auto p-3 font-mono text-xs leading-relaxed">
            {lastResult.logs.map((line, i) => (
              <div key={i} style={{ color: "var(--text-secondary)" }}>
                {line}
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
