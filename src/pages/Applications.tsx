import { useDeferredValue, useEffect, useMemo, useState } from "react";
import { ArrowDown, ArrowUp, ArrowUpDown, Check, Copy, RefreshCw, Search, X } from "lucide-react";
import { listApplications } from "../lib/tauri";
import type { InstalledApp } from "../types/security";

type SortField = "name" | "version" | "publisher" | "install_location" | "source_scope";

export function Applications() {
  const [apps, setApps] = useState<InstalledApp[]>([]);
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [scopeFilter, setScopeFilter] = useState<string>("All");
  const [sortField, setSortField] = useState<SortField>("name");
  const [sortAsc, setSortAsc] = useState(true);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    listApplications()
      .then((data) => {
        setApps(data);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  const scopeCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const app of apps) {
      counts.set(app.source_scope, (counts.get(app.source_scope) ?? 0) + 1);
    }
    return counts;
  }, [apps]);

  const scopes = useMemo(
    () => ["All", ...Array.from(scopeCounts.keys()).sort()],
    [scopeCounts],
  );

  const filtered = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase();
    const list = apps.filter((a) => {
      if (scopeFilter !== "All" && a.source_scope !== scopeFilter) return false;
      if (!q) return true;
      return (
        a.name.toLowerCase().includes(q) ||
        a.publisher.toLowerCase().includes(q) ||
        a.version.toLowerCase().includes(q) ||
        a.install_location.toLowerCase().includes(q) ||
        a.uninstall_command.toLowerCase().includes(q)
      );
    });

    return [...list].sort((a, b) => {
      const av = (a[sortField] ?? "").toLowerCase();
      const bv = (b[sortField] ?? "").toLowerCase();
      const cmp = av.localeCompare(bv);
      return sortAsc ? cmp : -cmp;
    });
  }, [apps, deferredQuery, scopeFilter, sortField, sortAsc]);

  const handleSort = (field: SortField) => {
    if (sortField === field) {
      setSortAsc((prev) => !prev);
    } else {
      setSortField(field);
      setSortAsc(true);
    }
  };

  const handleCopyPath = async (rowKey: string, path: string) => {
    if (!path) return;
    try {
      await navigator.clipboard.writeText(path);
      setCopiedKey(rowKey);
      window.setTimeout(() => setCopiedKey((prev) => (prev === rowKey ? null : prev)), 1500);
    } catch {
      // Clipboard unavailable
    }
  };

  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) {
      return <ArrowUpDown className="h-3 w-3 opacity-45" aria-hidden="true" />;
    }
    return sortAsc ? (
      <ArrowUp className="h-3 w-3" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
    ) : (
      <ArrowDown className="h-3 w-3" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
    );
  };

  const scopeTagStyle = (scope: string) => {
    if (scope.includes("HKCU")) {
      return {
        background: "rgba(8, 189, 186, 0.14)",
        color: "var(--teal)",
        border: "1px solid rgba(8, 189, 186, 0.35)",
      };
    }
    if (scope.includes("MSIX")) {
      return {
        background: "rgba(66, 190, 101, 0.14)",
        color: "var(--status-secure-text)",
        border: "1px solid rgba(66, 190, 101, 0.35)",
      };
    }
    if (scope.includes("64-bit")) {
      return {
        background: "var(--accent-soft)",
        color: "var(--accent-text)",
        border: "1px solid rgba(69, 137, 255, 0.35)",
      };
    }
    return {
      background: "var(--bg-inset)",
      color: "var(--text-secondary)",
      border: "1px solid var(--border-subtle)",
    };
  };

  if (loading) {
    return (
      <div
        className="surface-card flex h-64 items-center justify-center p-6 text-xs"
        style={{ color: "var(--text-muted)" }}
      >
        Loading installed applications...
      </div>
    );
  }

  if (error) {
    return (
      <div className="surface-card p-4 text-sm" style={{ color: "var(--status-critical-text)" }}>
        {error}
      </div>
    );
  }

  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-4">
      <div className="surface-card flex shrink-0 flex-wrap items-center justify-between gap-3 p-3">
        <div className="relative flex min-w-[240px] flex-1 items-center sm:max-w-md">
          <Search
            className="pointer-events-none absolute left-3 h-3.5 w-3.5"
            style={{ color: "var(--text-muted)" }}
            aria-hidden="true"
          />
          <input
            type="text"
            aria-label="Search installed applications"
            placeholder="Search application, publisher, version, or path..."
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

        <div className="flex flex-wrap items-center gap-1.5">
          {scopes.map((sc) => {
            const count = sc === "All" ? apps.length : (scopeCounts.get(sc) ?? 0);
            const active = scopeFilter === sc;
            return (
              <button
                key={sc}
                type="button"
                onClick={() => setScopeFilter(sc)}
                className={`min-h-[32px] cursor-pointer px-2.5 text-xs font-medium ${
                  active ? "btn-primary" : "btn-secondary"
                }`}
              >
                {sc} <span className="ml-1 font-mono opacity-80">({count})</span>
              </button>
            );
          })}
          <span className="ml-1 font-mono text-xs" style={{ color: "var(--text-muted)" }}>
            {filtered.length} / {apps.length}
          </span>
          <button
            type="button"
            onClick={load}
            className="btn-secondary inline-flex min-h-[32px] cursor-pointer items-center gap-1.5 px-2.5 text-xs font-medium"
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
          No applications match your filter.
        </div>
      ) : (
        <div className="table-shell min-h-0 flex-1">
          <table className="w-full table-fixed text-left text-sm">
            <thead>
              <tr>
                {(
                  [
                    ["name", "Name", "w-[26%]"],
                    ["version", "Version", "w-[11%]"],
                    ["publisher", "Publisher", "w-[16%]"],
                    ["install_location", "Install Path", "w-[35%]"],
                    ["source_scope", "Scope", "w-[12%]"],
                  ] as const
                ).map(([field, label, widthClass]) => (
                  <th key={field} className={`${widthClass} px-3 py-3`}>
                    <button
                      type="button"
                      onClick={() => handleSort(field)}
                      className="flex cursor-pointer items-center gap-1.5 text-left"
                    >
                      <span>{label}</span>
                      {renderSortIcon(field)}
                    </button>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filtered.map((app, i) => {
                const rowKey = `${app.name}-${app.source_scope}-${i}`;
                const displayPath = app.install_location || app.uninstall_command;
                const copied = copiedKey === rowKey;
                return (
                  <tr key={rowKey}>
                    <td className="px-3 py-2.5">
                      <div className="truncate text-[13px] font-medium leading-snug" title={app.name}>
                        {app.name}
                      </div>
                    </td>
                    <td
                      className="truncate px-3 py-2.5 font-mono text-xs"
                      style={{ color: "var(--text-secondary)" }}
                      title={app.version || "-"}
                    >
                      {app.version || "-"}
                    </td>
                    <td
                      className="truncate px-3 py-2.5 text-xs"
                      style={{ color: "var(--text-secondary)" }}
                      title={app.publisher || "-"}
                    >
                      {app.publisher || "-"}
                    </td>
                    <td className="px-3 py-2.5">
                      {displayPath ? (
                        <div className="flex items-center gap-2">
                          <span
                            className="min-w-0 flex-1 break-all font-mono text-xs leading-snug"
                            style={{ color: "var(--text-secondary)" }}
                            title={displayPath}
                          >
                            {displayPath}
                          </span>
                          <button
                            type="button"
                            onClick={() => handleCopyPath(rowKey, displayPath)}
                            className="btn-secondary inline-flex h-[26px] shrink-0 cursor-pointer items-center gap-1 px-2 text-xs"
                            title="Copy path"
                          >
                            {copied ? (
                              <Check
                                className="h-3 w-3"
                                style={{ color: "var(--status-secure-text)" }}
                                aria-hidden="true"
                              />
                            ) : (
                              <Copy className="h-3 w-3" aria-hidden="true" />
                            )}
                            <span>{copied ? "Copied" : "Copy"}</span>
                          </button>
                        </div>
                      ) : (
                        <span className="text-xs" style={{ color: "var(--text-muted)" }}>
                          -
                        </span>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5">
                      <span
                        className="inline-block whitespace-nowrap px-2 py-0.5 font-mono text-xs font-medium"
                        style={scopeTagStyle(app.source_scope)}
                      >
                        {app.source_scope}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
