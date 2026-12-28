import { useDeferredValue, useEffect, useMemo, useState } from "react";
import { ArrowDown, ArrowUp, ArrowUpDown, Search, X } from "lucide-react";
import { listApplications } from "../lib/tauri";
import type { InstalledApp } from "../types/security";

type SortField = "name" | "version" | "publisher" | "source_scope";

export function Applications() {
  const [apps, setApps] = useState<InstalledApp[]>([]);
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [scopeFilter, setScopeFilter] = useState<string>("All");
  const [sortField, setSortField] = useState<SortField>("name");
  const [sortAsc, setSortAsc] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    listApplications()
      .then((data) => {
        setApps(data);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoading(false));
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
        a.install_location.toLowerCase().includes(q)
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
        <div className="relative flex min-w-[260px] flex-1 items-center sm:max-w-md">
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
            className="inset-box min-h-[38px] w-full pl-9 pr-8 text-xs focus:outline-none"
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
                className={`min-h-[36px] cursor-pointer px-3 text-xs font-medium ${
                  active ? "btn-primary" : "btn-secondary"
                }`}
              >
                {sc} <span className="ml-1 font-mono opacity-80">({count})</span>
              </button>
            );
          })}
          <span className="ml-2 font-mono text-xs" style={{ color: "var(--text-muted)" }}>
            {filtered.length} / {apps.length}
          </span>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="surface-card flex flex-1 items-center justify-center p-8 text-center text-sm" style={{ color: "var(--text-muted)" }}>
          No applications match your filter.
        </div>
      ) : (
        <div className="table-shell min-h-0 flex-1">
          <table className="w-full table-fixed text-left text-sm">
            <thead>
              <tr>
                {(
                  [
                    ["name", "Name", "w-[44%]"],
                    ["version", "Version", "w-[16%]"],
                    ["publisher", "Publisher", "w-[24%]"],
                    ["source_scope", "Scope", "w-[16%]"],
                  ] as const
                ).map(([field, label, widthClass]) => (
                  <th key={field} className={`${widthClass} px-4 py-3`}>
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
              {filtered.map((app, i) => (
                <tr key={`${app.name}-${app.source_scope}-${i}`}>
                  <td className="px-4 py-3">
                    <div
                      className="truncate text-[13px] font-medium leading-snug"
                      title={app.install_location || app.name}
                    >
                      {app.name}
                    </div>
                  </td>
                  <td
                    className="truncate px-4 py-3 font-mono text-xs"
                    style={{ color: "var(--text-secondary)" }}
                    title={app.version || "-"}
                  >
                    {app.version || "-"}
                  </td>
                  <td
                    className="truncate px-4 py-3 text-xs"
                    style={{ color: "var(--text-secondary)" }}
                    title={app.publisher || "-"}
                  >
                    {app.publisher || "-"}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <span
                      className="inline-block whitespace-nowrap px-2 py-0.5 font-mono text-xs font-medium"
                      style={scopeTagStyle(app.source_scope)}
                    >
                      {app.source_scope}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
