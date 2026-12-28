import { useDeferredValue, useEffect, useMemo, useState } from "react";
import { StatusBadge } from "../components/StatusBadge";
import { listProcesses, verifyFileSignature } from "../lib/tauri";
import type { ProcessInfo, SignatureCheckResult } from "../types/security";

export function Processes() {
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
          className="btn-secondary h-[30px] cursor-pointer rounded-full px-3.5 text-xs font-medium"
        >
          Refresh ({filtered.length})
        </button>
      </div>

      <div className="table-shell min-h-0 flex-1">
        <table className="w-full table-fixed text-left text-sm">
          <thead>
            <tr>
              <th className="w-[10%] px-4 py-3">PID</th>
              <th className="w-[56%] px-4 py-3">Name</th>
              <th className="w-[14%] px-4 py-3">Memory</th>
              <th className="w-[20%] px-4 py-3 text-right">Signature</th>
            </tr>
          </thead>
          <tbody className="divide-y" style={{ borderColor: "var(--border-subtle)" }}>
            {filtered.slice(0, 200).map((p) => {
              const sig = p.exe_path ? sigs[p.exe_path] : undefined;
              return (
                <tr key={p.pid}>
                  <td className="px-4 py-2.5 font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                    {p.pid}
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="truncate font-medium" title={p.exe_path || p.name}>
                      {p.name}
                    </div>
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
                        className="btn-secondary min-h-[36px] cursor-pointer rounded-lg px-3 text-xs"
                      >
                        Verify
                      </button>
                    ) : (
                      <span className="text-xs" style={{ color: "var(--text-muted)" }}>N/A</span>
                    )}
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
