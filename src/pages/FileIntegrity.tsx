import { useEffect, useState } from "react";
import { StatusBadge } from "../components/StatusBadge";
import {
  addFileBaseline,
  listFileBaselines,
  removeFileBaseline,
  verifyFileBaselines,
} from "../lib/tauri";
import type { FileBaseline } from "../types/security";

export function FileIntegrity() {
  const [baselines, setBaselines] = useState<FileBaseline[]>([]);
  const [pathInput, setPathInput] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    listFileBaselines()
      .then((data) => {
        setBaselines(data);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  const handleAdd = async (targetPath: string) => {
    if (!targetPath.trim()) return;
    try {
      await addFileBaseline(targetPath.trim());
      setPathInput("");
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleVerify = async () => {
    try {
      setBaselines(await verifyFileBaselines());
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  if (loading) return <div className="h-64 animate-pulse rounded-xl surface-card" />;

  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-4">
      <div className="flex shrink-0 flex-wrap gap-2">
        <input
          type="text"
          aria-label="File path to monitor"
          placeholder="C:\Windows\System32\drivers\etc\hosts"
          value={pathInput}
          onChange={(e) => setPathInput(e.target.value)}
          className="inset-box min-h-[40px] flex-1 px-3 font-mono text-sm focus:outline-none"
        />
        <button
          type="button"
          onClick={() => handleAdd(pathInput)}
          className="btn-primary min-h-[40px] cursor-pointer rounded-lg px-4 text-xs"
        >
          Add Baseline
        </button>
        <button
          type="button"
          onClick={() => handleAdd(String.raw`C:\Windows\System32\drivers\etc\hosts`)}
          className="btn-secondary min-h-[40px] cursor-pointer rounded-lg px-3 text-xs"
        >
          + Hosts File
        </button>
        <button
          type="button"
          onClick={handleVerify}
          className="btn-secondary min-h-[40px] cursor-pointer rounded-lg px-4 text-xs"
        >
          Verify All
        </button>
      </div>

      {error && (
        <div className="rounded-lg p-3 text-xs" style={{ background: "var(--status-critical-bg)", color: "var(--status-critical-text)" }}>
          {error}
        </div>
      )}

      {baselines.length === 0 ? (
        <div className="surface-card flex flex-1 items-center justify-center p-8 text-center text-sm" style={{ color: "var(--text-muted)" }}>
          No monitored file baselines yet. Add a file path or click + Hosts File.
        </div>
      ) : (
        <div className="surface-card min-h-0 flex-1 divide-y overflow-y-auto" style={{ borderColor: "var(--border-subtle)" }}>
          {baselines.map((b) => (
            <div key={b.id} className="flex flex-wrap items-center justify-between gap-3 p-4">
              <div className="min-w-0 space-y-1">
                <div className="flex items-center gap-2">
                  <span className="truncate font-mono text-xs font-medium">{b.path}</span>
                  <StatusBadge status={b.status} />
                </div>
                <div className="truncate font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                  SHA-256: {b.sha256}
                </div>
              </div>
              <div className="flex gap-2">
                {b.status === "modified" && (
                  <button
                    type="button"
                    onClick={() => handleAdd(b.path)}
                    className="btn-primary min-h-[36px] cursor-pointer rounded-lg px-3 text-xs"
                  >
                    Re-baseline
                  </button>
                )}
                <button
                  type="button"
                  onClick={async () => {
                    await removeFileBaseline(b.id);
                    load();
                  }}
                  className="btn-secondary min-h-[36px] cursor-pointer rounded-lg px-3 text-xs"
                  style={{ color: "var(--status-critical-text)" }}
                >
                  Remove
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
