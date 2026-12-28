import { useEffect, useState } from "react";
import { listAiTools } from "../lib/tauri";
import type { AiToolEntry } from "../types/security";

export function AiTools() {
  const [tools, setTools] = useState<AiToolEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    listAiTools()
      .then((data) => {
        setTools(data);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="h-48 animate-pulse rounded-xl surface-card" />;
  if (error) {
    return (
      <div className="surface-card p-4 text-sm" style={{ color: "var(--status-critical-text)" }}>
        {error}
      </div>
    );
  }

  if (tools.length === 0) {
    return (
      <div className="surface-card flex h-[calc(100vh-96px)] min-h-[500px] items-center justify-center p-8 text-center text-sm" style={{ color: "var(--text-muted)" }}>
        No local AI/MCP configuration files detected in standard user paths.
      </div>
    );
  }

  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-3 overflow-y-auto">
      {tools.map((t) => (
        <div key={t.config_path} className="surface-card p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold">{t.tool_name}</span>
            <span
              className="rounded px-2 py-0.5 font-mono text-xs"
              style={{ background: "var(--accent-soft)", color: "var(--accent-text)" }}
            >
              {t.server_names.length} MCP server(s)
            </span>
          </div>
          <div className="mt-1 truncate font-mono text-xs" style={{ color: "var(--text-secondary)" }}>
            {t.config_path}
          </div>
          <div className="mt-1 truncate font-mono text-xs" style={{ color: "var(--text-muted)" }}>
            SHA-256: {t.sha256}
          </div>
          {t.server_names.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {t.server_names.map((s) => (
                <span key={s} className="inset-box px-2 py-0.5 font-mono text-xs">
                  {s}
                </span>
              ))}
            </div>
          )}
          {t.risk_flags.length > 0 && (
            <ul
              className="mt-3 space-y-1 rounded-lg p-3 text-xs"
              style={{ background: "var(--status-warning-bg)", color: "var(--status-warning-text)" }}
            >
              {t.risk_flags.map((flag, i) => (
                <li key={i}>{flag}</li>
              ))}
            </ul>
          )}
        </div>
      ))}
    </div>
  );
}
