import { useDeferredValue, useEffect, useMemo, useState } from "react";
import { OctagonX, RefreshCw } from "lucide-react";
import type { RemediationPreview } from "../components/RemediationModal";
import { StatusBadge } from "../components/StatusBadge";
import { listProcesses, terminateProcess, verifyFileSignature } from "../lib/tauri";
import type { ProcessInfo, SignatureCheckResult } from "../types/security";

interface ProcessesProps {
  onRequestRemediation: (preview: RemediationPreview) => void;
}

export function Processes({ onRequestRemediation }: ProcessesProps) {
  const [procs, setProcs] = useState<ProcessInfo[]>([]);
  const [sigs, setSigs] = useState<Record<string, SignatureCheckResult>>({});
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    listProcesses()
      .then((data) => {
        setProcs(data);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  const filtered = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase();
    if (!q) return procs;
    return procs.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.exe_path.toLowerCase().includes(q) ||
        String(p.pid).includes(q),
    );
  }, [procs, deferredQuery]);

  const handleVerify = async (exePath: string) => {
    const res = await verifyFileSignature(exePath);
    setSigs((prev) => ({ ...prev, [exePath]: res }));
  };

  const handleStop = (proc: ProcessInfo) => {
    onRequestRemediation({
      title: `Stop Process: ${proc.name}`,
      targetResource: `PID ${proc.pid} (${proc.exe_path || proc.name})`,
      stateBefore: `Process '${proc.name}' is running (${proc.memory_mb} MB RAM).`,
      stateAfter: "Process terminated via native OS kill signal.",
      sideEffects: "Any unsaved work in this process will be lost.",
      requiredPrivilege: "Standard user (or Administrator for system/elevated processes)",
      rollbackPlan: "Relaunch the application manually if needed.",
      onApprove: async () => {
        await terminateProcess(proc.pid);
        load();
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
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3">
        <input
          type="text"
          aria-label="Filter processes"
          placeholder="Search process name, PID, or path..."
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          className="pill-input w-full max-w-md px-3.5 text-xs focus:outline-none"
        />
        <button
          type="button"
          onClick={load}
          className="btn-secondary inline-flex h-[32px] cursor-pointer items-center gap-1.5 rounded-full px-3.5 text-xs font-medium"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Refresh ({filtered.length})</span>
        </button>
      </div>

      <div className="table-shell min-h-0 flex-1">
        <table className="w-full table-fixed text-left text-sm">
          <thead>
            <tr>
              <th className="w-[10%] px-4 py-3">PID</th>
              <th className="w-[46%] px-4 py-3">Process</th>
              <th className="w-[12%] px-4 py-3">Memory</th>
              <th className="w-[16%] px-4 py-3 text-right">Signature</th>
              <th className="w-[16%] px-4 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
            {filtered.slice(0, 250).map((p) => {
              const sig = p.exe_path ? sigs[p.exe_path] : undefined;
              const protectedPid = p.pid === 0 || p.pid === 4;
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
                  <td className="px-4 py-2.5 font-mono text-xs">{p.memory_mb} MB</td>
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
                      <span>Stop</span>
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
