import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { Activity, ArrowDown, ArrowUp, Cpu, MemoryStick, OctagonX, Pause, Play, RefreshCw } from "lucide-react";
import type { RemediationPreview } from "../components/RemediationModal";
import { StatusBadge } from "../components/StatusBadge";
import { listProcesses, terminateProcess, verifyFileSignature } from "../lib/tauri";
import type { ProcessInfo, SignatureCheckResult } from "../types/security";

interface ProcessesProps {
  active?: boolean;
  onRequestRemediation: (preview: RemediationPreview) => void;
}

export function Processes({ active = true, onRequestRemediation }: ProcessesProps) {
  const [procs, setProcs] = useState<ProcessInfo[]>([]);
  const [sigs, setSigs] = useState<Record<string, SignatureCheckResult>>({});
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [loading, setLoading] = useState(true);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [sortCol, setSortCol] = useState<"name" | "pid" | "memory" | "threads">("memory");
  const [sortAsc, setSortAsc] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mountedRef = useRef(true);
  const inFlightRef = useRef(false);

  const load = useCallback((silent = false) => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    if (!silent) setLoading(true);
    listProcesses()
      .then((data) => {
        if (!mountedRef.current) return;
        setProcs(data);
        setError(null);
      })
      .catch((err) => {
        if (mountedRef.current) {
          setError(err instanceof Error ? err.message : String(err));
        }
      })
      .finally(() => {
        inFlightRef.current = false;
        if (mountedRef.current && !silent) setLoading(false);
      });
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    load();
    return () => {
      mountedRef.current = false;
    };
  }, [load]);

  useEffect(() => {
    if (!active || !autoRefresh) return;
    const id = window.setInterval(() => {
      if (!document.hidden) load(true);
    }, 3000);
    return () => window.clearInterval(id);
  }, [active, autoRefresh, load]);

  const filtered = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase();
    const list = !q
      ? procs
      : procs.filter(
          (p) =>
            p.name.toLowerCase().includes(q) ||
            p.exe_path.toLowerCase().includes(q) ||
            String(p.pid).includes(q),
        );
    const dir = sortAsc ? 1 : -1;
    return [...list].sort((a, b) => {
      switch (sortCol) {
        case "name":
          return a.name.localeCompare(b.name) * dir;
        case "pid":
          return (a.pid - b.pid) * dir;
        case "threads":
          return (a.thread_count - b.thread_count) * dir;
        default:
          return (a.memory_mb - b.memory_mb) * dir;
      }
    });
  }, [procs, deferredQuery, sortCol, sortAsc]);

  const toggleSort = (col: typeof sortCol) => {
    if (sortCol === col) setSortAsc((v) => !v);
    else {
      setSortCol(col);
      setSortAsc(col === "name" || col === "pid");
    }
  };

  const stats = useMemo(() => {
    let totalMem = 0;
    let totalThreads = 0;
    let maxMem = 1;
    for (const p of procs) {
      totalMem += p.memory_mb;
      totalThreads += p.thread_count;
      if (p.memory_mb > maxMem) maxMem = p.memory_mb;
    }
    return { count: procs.length, totalMem, totalThreads, maxMem };
  }, [procs]);

  const handleVerify = async (exePath: string) => {
    const res = await verifyFileSignature(exePath);
    setSigs((prev) => ({ ...prev, [exePath]: res }));
  };

  const handleStop = (proc: ProcessInfo) => {
    onRequestRemediation({
      title: `End Task: ${proc.name}`,
      targetResource: `PID ${proc.pid} (${proc.exe_path || proc.name})`,
      stateBefore: `Process '${proc.name}' is running (${proc.memory_mb} MB RAM, ${proc.thread_count} threads).`,
      stateAfter: "Process terminated via native OS kill signal.",
      sideEffects: "Any unsaved work in this process will be lost.",
      requiredPrivilege: "Standard user (or Administrator for system/elevated processes)",
      rollbackPlan: "Relaunch the application manually if needed.",
      onApprove: async () => {
        await terminateProcess(proc.pid);
        load(true);
      },
    });
  };

  if (loading) return <div className="h-64 animate-pulse rounded-xl surface-card" />;
  if (error) {
    return (
      <div className="surface-card p-4 text-sm" style={{ color: "var(--status-critical-text)" }}>
        {error}
      </div>
    );
  }

  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-4">
      <div className="grid shrink-0 grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="surface-card flex items-center gap-3 p-3.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg" style={{ background: "var(--accent-soft)", color: "var(--accent-text)" }}>
            <Activity className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="font-mono text-lg font-semibold tabular-nums">{stats.count}</div>
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>Total Processes</div>
          </div>
        </div>
        <div className="surface-card flex items-center gap-3 p-3.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg" style={{ background: "var(--accent-soft)", color: "var(--accent-text)" }}>
            <MemoryStick className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="font-mono text-lg font-semibold tabular-nums">{stats.totalMem.toLocaleString()} MB</div>
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>Total Memory</div>
          </div>
        </div>
        <div className="surface-card flex items-center gap-3 p-3.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg" style={{ background: "var(--accent-soft)", color: "var(--accent-text)" }}>
            <Cpu className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="font-mono text-lg font-semibold tabular-nums">{stats.totalThreads.toLocaleString()}</div>
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>Total Threads</div>
          </div>
        </div>
      </div>

      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3">
        <input
          type="text"
          aria-label="Filter processes"
          placeholder="Search process name, PID, or path..."
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          className="pill-input w-full max-w-md px-3.5 text-xs focus:outline-none"
        />
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setAutoRefresh((v) => !v)}
            className={`inline-flex h-[32px] cursor-pointer items-center gap-1.5 rounded-full px-3.5 text-xs font-medium ${
              autoRefresh ? "btn-primary" : "btn-secondary"
            }`}
          >
            {autoRefresh ? <Pause className="h-3.5 w-3.5" aria-hidden="true" /> : <Play className="h-3.5 w-3.5" aria-hidden="true" />}
            <span>{autoRefresh ? "Live (3s)" : "Auto Refresh"}</span>
          </button>
          <button
            type="button"
            onClick={() => load()}
            className="btn-secondary inline-flex h-[32px] cursor-pointer items-center gap-1.5 rounded-full px-3.5 text-xs font-medium"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Refresh ({filtered.length})</span>
          </button>
        </div>
      </div>

      <div className="table-shell min-h-0 flex-1">
        <table className="w-full table-fixed text-left text-sm">
          <thead>
            <tr>
              <th className="w-[9%] px-4 py-3">
                <button type="button" onClick={() => toggleSort("pid")} className="inline-flex cursor-pointer items-center gap-1 font-semibold hover:opacity-80">
                  <span>PID</span>
                  {sortCol === "pid" && (sortAsc ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />)}
                </button>
              </th>
              <th className="w-[39%] px-4 py-3">
                <button type="button" onClick={() => toggleSort("name")} className="inline-flex cursor-pointer items-center gap-1 font-semibold hover:opacity-80">
                  <span>Process</span>
                  {sortCol === "name" && (sortAsc ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />)}
                </button>
              </th>
              <th className="w-[15%] px-4 py-3">
                <button type="button" onClick={() => toggleSort("memory")} className="inline-flex cursor-pointer items-center gap-1 font-semibold hover:opacity-80">
                  <span>Memory</span>
                  {sortCol === "memory" && (sortAsc ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />)}
                </button>
              </th>
              <th className="w-[9%] px-4 py-3 text-right">
                <button type="button" onClick={() => toggleSort("threads")} className="inline-flex cursor-pointer items-center gap-1 font-semibold hover:opacity-80">
                  <span>Threads</span>
                  {sortCol === "threads" && (sortAsc ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />)}
                </button>
              </th>
              <th className="w-[14%] px-4 py-3 text-right">Signature</th>
              <th className="w-[14%] px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
            {filtered.slice(0, 250).map((p) => {
              const sig = p.exe_path ? sigs[p.exe_path] : undefined;
              const protectedPid = p.pid === 0 || p.pid === 4;
              const memPct = Math.min(100, Math.max(2, Math.round((p.memory_mb / stats.maxMem) * 100)));
              return (
                <tr key={p.pid}>
                  <td className="px-4 py-2.5 font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                    {p.pid}
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="truncate font-medium" title={p.exe_path || p.name}>
                      {p.name}
                    </div>
                    {p.exe_path && (
                      <div
                        className="truncate font-mono text-xs"
                        style={{ color: "var(--text-muted)" }}
                        title={p.exe_path}
                      >
                        {p.exe_path}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="font-mono text-xs tabular-nums">{p.memory_mb.toFixed(1)} MB</div>
                    <div className="mt-1 h-1 w-full overflow-hidden rounded-full" style={{ background: "var(--border-subtle)" }}>
                      <div
                        className="h-full rounded-full"
                        style={{ width: `${memPct}%`, background: "var(--accent)" }}
                      />
                    </div>
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono text-xs tabular-nums" style={{ color: "var(--text-secondary)" }}>
                    {p.thread_count}
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    {sig ? (
                      <span title={sig.details}>
                        <StatusBadge
                          status={
                            sig.status === "signed"
                              ? "secure"
                              : sig.status === "unsigned"
                                ? "warning"
                                : "unknown"
                          }
                        />
                      </span>
                    ) : p.exe_path ? (
                      <button
                        type="button"
                        onClick={() => handleVerify(p.exe_path)}
                        className="btn-secondary min-h-[30px] cursor-pointer rounded-lg px-2.5 text-xs"
                      >
                        Verify
                      </button>
                    ) : (
                      <span className="text-xs" style={{ color: "var(--text-muted)" }}>
                        N/A
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    <button
                      type="button"
                      disabled={protectedPid}
                      onClick={() => handleStop(p)}
                      className="btn-danger inline-flex min-h-[30px] cursor-pointer items-center gap-1 rounded-lg px-2.5 text-xs disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      <OctagonX className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>End Task</span>
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
