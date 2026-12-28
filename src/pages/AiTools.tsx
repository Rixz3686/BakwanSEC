import { useDeferredValue, useEffect, useMemo, useState } from "react";
import { Check, Copy, RefreshCw, Search, X } from "lucide-react";
import { listAiTools } from "../lib/tauri";
import type { AiToolEntry } from "../types/security";

export function AiTools() {
  const [tools, setTools] = useState<AiToolEntry[]>([]);
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [copiedPath, setCopiedPath] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    listAiTools()
      .then((data) => {
        setTools(data);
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
    if (!q) return tools;
    return tools.filter(
      (t) =>
        t.tool_name.toLowerCase().includes(q) ||
        t.config_path.toLowerCase().includes(q) ||
        t.server_names.some((s) => s.toLowerCase().includes(q)),
    );
  }, [tools, deferredQuery]);

  const handleCopy = async (path: string) => {
    try {
      await navigator.clipboard.writeText(path);
      setCopiedPath(path);
      window.setTimeout(() => setCopiedPath((prev) => (prev === path ? null : prev)), 1500);
    } catch {
      // Clipboard unavailable
    }
  };

  if (loading) return <div className="h-48 animate-pulse rounded-xl surface-card" />;
  if (error) {
    return (
      <div className="surface-card p-4 text-sm" style={{ color: "var(--status-critical-text)" }}>
        {error}
      </div>
    );
  }

  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-3">
      <div className="surface-card flex shrink-0 flex-wrap items-center justify-between gap-3 p-3">
        <div className="relative flex min-w-[240px] flex-1 items-center sm:max-w-md">
          <Search
            className="pointer-events-none absolute left-3 h-3.5 w-3.5"
            style={{ color: "var(--text-muted)" }}
            aria-hidden="true"
          />
          <input
            type="text"
            aria-label="Search AI tools"
            placeholder="Search AI tool, CLI, MCP server, or path..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="inset-box min-h-[36px] w-full pl-9 pr-8 text-xs focus:outline-none"
          />
          {query && (
            <button
              type="button"
              aria-label="Clear search"
              onClick={() => setQuery("")}
              className="absolute right-2 flex h-6 w-6 cursor-pointer items-center justify-center"
              style={{ color: "var(--text-muted)" }}
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          <span className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>
            {filtered.length} / {tools.length} detected
          </span>
          <button
            type="button"
            onClick={load}
            className="btn-secondary inline-flex h-[32px] cursor-pointer items-center gap-1.5 px-3 text-xs font-medium"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div
          className="surface-card flex flex-1 items-center justify-center p-8 text-center text-sm"
          style={{ color: "var(--text-muted)" }}
        >
          No local AI tools, CLIs, or MCP configuration files matched.
        </div>
      ) : (
        <div className="min-h-0 flex-1 space-y-3 overflow-y-auto pr-1">
          {filtered.map((t) => {
            const copied = copiedPath === t.config_path;
            return (
              <div key={t.config_path} className="surface-card p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold">{t.tool_name}</span>
                  <div className="flex items-center gap-2">
                    <span
                      className="rounded px-2 py-0.5 font-mono text-xs"
                      style={{ background: "var(--accent-soft)", color: "var(--accent-text)" }}
                    >
                      {t.server_names.length > 0
                        ? `${t.server_names.length} MCP server(s)`
                        : "Detected"}
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopy(t.config_path)}
                      className="btn-secondary inline-flex h-[26px] cursor-pointer items-center gap-1 px-2 text-xs"
                      title="Copy full path"
                    >
                      {copied ? (
                        <Check className="h-3 w-3" style={{ color: "var(--status-secure-text)" }} aria-hidden="true" />
                      ) : (
                        <Copy className="h-3 w-3" aria-hidden="true" />
                      )}
                      <span>{copied ? "Copied" : "Copy Path"}</span>
                    </button>
                  </div>
                </div>
                <div
                  className="mt-1.5 break-all font-mono text-xs"
                  style={{ color: "var(--text-secondary)" }}
                >
                  {t.config_path}
                </div>
                <div className="mt-1 truncate font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                  SHA-256 / Status: {t.sha256}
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
            );
          })}
        </div>
      )}
    </div>
  );
}
