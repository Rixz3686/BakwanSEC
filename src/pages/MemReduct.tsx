import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { MemoryStick, RefreshCw, ShieldAlert } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import {
  getMemorySnapshot,
  runMemoryClean,
  updateMemoryAutoConfig,
} from "../lib/tauri";
import type {
  MemoryAutoConfig,
  MemoryCleanReport,
  MemorySnapshot,
} from "../types/security";

interface MemReductProps {
  isAdmin: boolean;
  active?: boolean;
  onRelaunchAdmin: () => void;
  onToast: (msg: string) => void;
}

const LIGHT_AREAS = ["working_sets", "standby_list_low"];
const RECOMMENDED_AREAS = [
  "working_sets",
  "system_file_cache",
  "standby_list_low",
  "combine_memory_lists",
];
const AGGRESSIVE_AREAS = [
  "working_sets",
  "system_file_cache",
  "standby_list_low",
  "combine_memory_lists",
  "modified_page_list",
  "standby_list",
];

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 MB";
  const gb = bytes / (1024 * 1024 * 1024);
  if (gb >= 1) return `${gb.toFixed(2)} GB`;
  const mb = bytes / (1024 * 1024);
  return `${mb.toFixed(1)} MB`;
}

export function MemReduct({ isAdmin, active = true, onRelaunchAdmin, onToast }: MemReductProps) {
  const [snap, setSnap] = useState<MemorySnapshot | null>(null);
  const [selectedAreas, setSelectedAreas] = useState<string[]>(RECOMMENDED_AREAS);
  const [autoConfig, setAutoConfig] = useState<MemoryAutoConfig>({
    enabled: false,
    threshold_percent: 80,
    interval_minutes: 30,
    areas: RECOMMENDED_AREAS,
  });
  const [lastReport, setLastReport] = useState<MemoryCleanReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [cleaning, setCleaning] = useState(false);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const inFlightRef = useRef(false);
  const initializedRef = useRef(false);

  const refresh = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    try {
      const data = await getMemorySnapshot();
      if (!mountedRef.current) return;
      setSnap(data);
      if (!initializedRef.current) {
        initializedRef.current = true;
        setAutoConfig(data.auto_config);
        setSelectedAreas(data.auto_config.areas);
      }
      setError(null);
    } catch (err) {
      if (mountedRef.current) {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      inFlightRef.current = false;
      if (mountedRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    let disposed = false;
    refresh();
    const unlistenPromise = listen<MemoryCleanReport>("memory-cleaned", (event) => {
      if (!disposed && event.payload) {
        setLastReport(event.payload);
        refresh();
      }
    });
    return () => {
      disposed = true;
      mountedRef.current = false;
      unlistenPromise.then((unlisten) => unlisten());
    };
  }, [refresh]);

  useEffect(() => {
    if (!active) return;
    const id = window.setInterval(() => {
      if (!document.hidden) refresh();
    }, 2000);
    const onVis = () => {
      if (!document.hidden) refresh();
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [active, refresh]);

  const toggleArea = (id: string) => {
    setSelectedAreas((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const applyPreset = (areas: string[], label: string) => {
    setSelectedAreas(areas);
    setAutoConfig((prev) => ({ ...prev, areas }));
    onToast(`Preset applied: ${label}`);
  };

  const handleCleanNow = async () => {
    if (selectedAreas.length === 0) {
      onToast("Select at least one memory area first.");
      return;
    }
    setCleaning(true);
    try {
      const report = await runMemoryClean(selectedAreas);
      setLastReport(report);
      await refresh();
      onToast(`Memory cleaned: ${formatBytes(report.freed_bytes)} freed in ${report.duration_ms} ms.`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      if (mountedRef.current) setCleaning(false);
    }
  };

  const handleSavePolicy = async () => {
    setSavingPolicy(true);
    try {
      const saved = await updateMemoryAutoConfig({
        ...autoConfig,
        areas: selectedAreas.length > 0 ? selectedAreas : RECOMMENDED_AREAS,
      });
      setAutoConfig(saved);
      onToast("Auto-Clean policy saved.");
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      if (mountedRef.current) setSavingPolicy(false);
    }
  };

  const ramBarColor = useMemo(() => {
    const pct = snap?.physical_percent ?? 0;
    if (pct >= 85) return "var(--status-critical-text)";
    if (pct >= 70) return "var(--status-warning-text)";
    return "var(--accent)";
  }, [snap?.physical_percent]);

  if (loading && !snap) {
    return (
      <div
        className="surface-card flex h-64 items-center justify-center p-6 text-xs"
        style={{ color: "var(--text-muted)" }}
      >
        Loading native memory telemetry...
      </div>
    );
  }

  if (error || !snap) {
    return (
      <div className="surface-card p-4 text-sm" style={{ color: "var(--status-critical-text)" }}>
        {error ?? "Failed to read memory telemetry."}
      </div>
    );
  }

  const effectiveAdmin = snap.is_admin || isAdmin;

  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-4">
      <div className="grid shrink-0 grid-cols-1 gap-4 md:grid-cols-3">
        <div className="surface-card flex flex-col justify-between gap-3 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
              Physical Memory (RAM)
            </span>
            <span className="font-mono text-sm font-semibold tabular-nums" style={{ color: ramBarColor }}>
              {snap.physical_percent}%
            </span>
          </div>
          <div className="h-2 w-full overflow-hidden rounded-full" style={{ background: "var(--bg-inset)" }}>
            <div
              className="h-full rounded-full transition-all duration-300"
              style={{ width: `${Math.min(100, snap.physical_percent)}%`, background: ramBarColor }}
            />
          </div>
          <div className="flex items-center justify-between text-xs tabular-nums" style={{ color: "var(--text-secondary)" }}>
            <span>Used: {formatBytes(snap.physical_used_bytes)}</span>
            <span>Free: {formatBytes(snap.physical_free_bytes)} / {formatBytes(snap.physical_total_bytes)}</span>
          </div>
        </div>

        <div className="surface-card flex flex-col justify-between gap-3 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
              Commit / Page File
            </span>
            <span className="font-mono text-sm font-semibold tabular-nums">
              {snap.pagefile_percent}%
            </span>
          </div>
          <div className="h-2 w-full overflow-hidden rounded-full" style={{ background: "var(--bg-inset)" }}>
            <div
              className="h-full rounded-full transition-all duration-300"
              style={{ width: `${Math.min(100, snap.pagefile_percent)}%`, background: "var(--teal)" }}
            />
          </div>
          <div className="flex items-center justify-between text-xs tabular-nums" style={{ color: "var(--text-secondary)" }}>
            <span>Commit: {formatBytes(snap.commit_total_bytes)}</span>
            <span>Limit: {formatBytes(snap.commit_limit_bytes)}</span>
          </div>
        </div>

        <div className="surface-card flex flex-col justify-between gap-2.5 p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider" style={{ color: "var(--text-muted)" }}>
              System Cache & Kernel
            </span>
            <span className="font-mono text-xs tabular-nums" style={{ color: "var(--text-secondary)" }}>
              {snap.process_count} procs
            </span>
          </div>
          <div className="flex items-center justify-between text-xs tabular-nums">
            <span style={{ color: "var(--text-muted)" }}>System Cache</span>
            <span className="font-mono font-medium">{formatBytes(snap.system_cache_bytes)}</span>
          </div>
          <div className="flex items-center justify-between text-xs tabular-nums">
            <span style={{ color: "var(--text-muted)" }}>Kernel Paged / Non-Paged</span>
            <span className="font-mono font-medium">
              {formatBytes(snap.kernel_paged_bytes)} / {formatBytes(snap.kernel_nonpaged_bytes)}
            </span>
          </div>
          <div className="flex items-center justify-between text-xs tabular-nums">
            <span style={{ color: "var(--text-muted)" }}>Threads / Handles</span>
            <span className="font-mono font-medium">
              {snap.thread_count.toLocaleString()} / {snap.handle_count.toLocaleString()}
            </span>
          </div>
        </div>
      </div>

      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleCleanNow}
            disabled={cleaning || selectedAreas.length === 0}
            className="btn-primary flex h-[34px] cursor-pointer items-center gap-2 rounded-full px-4 text-xs font-medium disabled:opacity-50"
          >
            {cleaning ? (
              <RefreshCw className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <MemoryStick className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>{cleaning ? "Cleaning Memory..." : "Clean Memory Now"}</span>
          </button>

          <button
            type="button"
            onClick={() => applyPreset(LIGHT_AREAS, "Light")}
            className="btn-secondary h-[34px] cursor-pointer rounded-full px-3.5 text-xs font-medium"
          >
            Light
          </button>
          <button
            type="button"
            onClick={() => applyPreset(RECOMMENDED_AREAS, "Recommended")}
            className="btn-secondary h-[34px] cursor-pointer rounded-full px-3.5 text-xs font-medium"
          >
            Recommended
          </button>
          <button
            type="button"
            onClick={() => applyPreset(AGGRESSIVE_AREAS, "Aggressive")}
            className="btn-secondary h-[34px] cursor-pointer rounded-full px-3.5 text-xs font-medium"
          >
            Aggressive
          </button>
        </div>

        {!effectiveAdmin && (
          <button
            type="button"
            onClick={onRelaunchAdmin}
            className="btn-secondary flex h-[34px] cursor-pointer items-center gap-2 rounded-full px-3.5 text-xs font-medium"
            style={{ color: "var(--status-warning-text)" }}
          >
            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Relaunch as Admin for Standby/Working Set Purge</span>
          </button>
        )}
      </div>

      <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 lg:grid-cols-12">
        <div className="surface-card flex min-h-0 flex-col lg:col-span-7">
          <div className="flex shrink-0 items-center justify-between border-b px-4 py-3" style={{ borderColor: "var(--border-subtle)" }}>
            <h2 className="text-sm font-semibold">Memory Reduction Areas</h2>
            <span className="text-xs tabular-nums" style={{ color: "var(--text-muted)" }}>
              {selectedAreas.length} / {snap.areas.length} selected
            </span>
          </div>
          <div className="min-h-0 flex-1 divide-y overflow-y-auto" style={{ borderColor: "var(--border-subtle)" }}>
            {snap.areas.map((area) => {
              const checked = selectedAreas.includes(area.id);
              return (
                <label
                  key={area.id}
                  className="flex cursor-pointer items-start gap-3 px-4 py-3 transition-colors hover:bg-[var(--bg-hover)]"
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggleArea(area.id)}
                    className="mt-1 h-4 w-4 cursor-pointer accent-[var(--accent)]"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-medium">{area.name}</span>
                      <StatusBadge status={area.risk === "medium" ? "warning" : "secure"} />
                    </div>
                    <p className="mt-1 text-xs" style={{ color: "var(--text-muted)" }}>
                      {area.description}
                    </p>
                  </div>
                </label>
              );
            })}
          </div>
        </div>

        <div className="flex min-h-0 flex-col gap-4 lg:col-span-5">
          <div className="surface-card flex shrink-0 flex-col gap-3 p-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold">Auto-Clean Policy</h2>
              <label className="flex cursor-pointer items-center gap-2 text-xs font-medium">
                <input
                  type="checkbox"
                  checked={autoConfig.enabled}
                  onChange={(e) =>
                    setAutoConfig((prev) => ({ ...prev, enabled: e.target.checked }))
                  }
                  className="h-4 w-4 cursor-pointer accent-[var(--accent)]"
                />
                <span>{autoConfig.enabled ? "Enabled" : "Disabled"}</span>
              </label>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <label className="flex flex-col gap-1.5 text-xs">
                <span style={{ color: "var(--text-muted)" }}>RAM Threshold (%)</span>
                <input
                  type="number"
                  min={50}
                  max={95}
                  value={autoConfig.threshold_percent}
                  onChange={(e) =>
                    setAutoConfig((prev) => ({
                      ...prev,
                      threshold_percent: Math.min(95, Math.max(50, Number(e.target.value) || 80)),
                    }))
                  }
                  className="pill-input px-3 text-xs focus:outline-none"
                />
              </label>

              <label className="flex flex-col gap-1.5 text-xs">
                <span style={{ color: "var(--text-muted)" }}>Interval (minutes, 0 = off)</span>
                <input
                  type="number"
                  min={0}
                  max={240}
                  value={autoConfig.interval_minutes}
                  onChange={(e) =>
                    setAutoConfig((prev) => ({
                      ...prev,
                      interval_minutes: Math.min(240, Math.max(0, Number(e.target.value) || 0)),
                    }))
                  }
                  className="pill-input px-3 text-xs focus:outline-none"
                />
              </label>
            </div>

            <div className="flex justify-end">
              <button
                type="button"
                onClick={handleSavePolicy}
                disabled={savingPolicy}
                className="btn-secondary h-[32px] cursor-pointer rounded-full px-4 text-xs font-medium disabled:opacity-50"
              >
                {savingPolicy ? "Saving..." : "Save Policy"}
              </button>
            </div>
          </div>

          <div className="surface-card flex min-h-0 flex-1 flex-col">
            <div className="flex shrink-0 items-center justify-between border-b px-4 py-3" style={{ borderColor: "var(--border-subtle)" }}>
              <h2 className="text-sm font-semibold">Last Clean Result</h2>
              {lastReport && (
                <span className="font-mono text-xs tabular-nums" style={{ color: "var(--status-secure-text)" }}>
                  {formatBytes(lastReport.freed_bytes)} freed ({lastReport.duration_ms} ms)
                </span>
              )}
            </div>

            {!lastReport ? (
              <div className="flex flex-1 items-center justify-center p-4 text-xs" style={{ color: "var(--text-muted)" }}>
                Run Clean Memory Now to inspect NTSTATUS results per area.
              </div>
            ) : (
              <div className="min-h-0 flex-1 space-y-2 overflow-y-auto p-4">
                <div className="flex items-center justify-between rounded-md px-3 py-2 text-xs" style={{ background: "var(--bg-inset)" }}>
                  <span style={{ color: "var(--text-muted)" }}>Usage Delta</span>
                  <span className="font-mono font-medium tabular-nums">
                    {lastReport.before_percent}% -&gt; {lastReport.after_percent}%
                  </span>
                </div>
                {lastReport.results.map((r) => (
                  <div
                    key={r.id}
                    className="flex items-center justify-between gap-2 rounded-md border px-3 py-2"
                    style={{ borderColor: "var(--border-subtle)" }}
                  >
                    <div className="min-w-0">
                      <div className="truncate text-xs font-medium">{r.name}</div>
                      <div className="truncate text-xs" style={{ color: "var(--text-muted)" }} title={r.detail}>
                        {r.detail}
                      </div>
                    </div>
                    <StatusBadge
                      status={
                        r.status === "ok"
                          ? "secure"
                          : r.status === "skipped"
                            ? "warning"
                            : "critical"
                      }
                    />
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
