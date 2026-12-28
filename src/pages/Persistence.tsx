import { useDeferredValue, useEffect, useMemo, useState } from "react";
import { Search, X } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { listPersistenceItems } from "../lib/tauri";
import type { PersistenceItem } from "../types/security";

export function Persistence() {
  const [items, setItems] = useState<PersistenceItem[]>([]);
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [mechFilter, setMechFilter] = useState<string>("All");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    listPersistenceItems()
      .then((data) => {
        setItems(data);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoading(false));
  }, []);

  const mechCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of items) {
      counts.set(item.mechanism, (counts.get(item.mechanism) ?? 0) + 1);
    }
    return counts;
  }, [items]);

  const mechanisms = useMemo(
    () => ["All", ...Array.from(mechCounts.keys()).sort()],
    [mechCounts],
  );

  const filtered = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase();
    return items.filter((i) => {
      if (mechFilter !== "All" && i.mechanism !== mechFilter) return false;
      if (!q) return true;
      return (
        i.name.toLowerCase().includes(q) ||
        i.command.toLowerCase().includes(q) ||
        i.mechanism.toLowerCase().includes(q) ||
        i.scope.toLowerCase().includes(q)
      );
    });
  }, [items, deferredQuery, mechFilter]);

  if (loading) {
    return (
      <div
        className="surface-card flex h-64 items-center justify-center p-6 text-xs"
        style={{ color: "var(--text-muted)" }}
      >
        Loading persistence entries...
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
            aria-label="Filter persistence items"
            placeholder="Search startup name, command, mechanism, or scope..."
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
          {mechanisms.map((mech) => {
            const count = mech === "All" ? items.length : (mechCounts.get(mech) ?? 0);
            const active = mechFilter === mech;
            return (
              <button
                key={mech}
                type="button"
                onClick={() => setMechFilter(mech)}
                className={`min-h-[36px] cursor-pointer px-3 text-xs font-medium ${
                  active ? "btn-primary" : "btn-secondary"
                }`}
              >
                {mech} <span className="ml-1 font-mono opacity-80">({count})</span>
              </button>
            );
          })}
          <span className="ml-2 font-mono text-xs" style={{ color: "var(--text-muted)" }}>
            {filtered.length} / {items.length}
          </span>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="surface-card flex flex-1 items-center justify-center p-8 text-center text-sm" style={{ color: "var(--text-muted)" }}>
          No persistence items match your filter.
        </div>
      ) : (
        <div className="table-shell min-h-0 flex-1">
          <table className="w-full table-fixed text-left text-sm">
            <thead>
              <tr>
                <th className="w-[22%] px-4 py-3">Name</th>
                <th className="w-[16%] px-4 py-3">Mechanism</th>
                <th className="w-[12%] px-4 py-3">Scope</th>
                <th className="w-[38%] px-4 py-3">Command</th>
                <th className="w-[12%] px-4 py-3">Risk</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((item, idx) => (
                <tr key={`${item.mechanism}-${item.name}-${idx}`}>
                  <td className="px-4 py-3">
                    <div
                      className="truncate text-[13px] font-medium"
                      title={item.risk_reason ? `${item.name} - ${item.risk_reason}` : item.name}
                    >
                      {item.name}
                    </div>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <span
                      className="inline-block whitespace-nowrap px-2 py-0.5 font-mono text-xs"
                      style={{
                        background: "var(--accent-soft)",
                        color: "var(--accent-text)",
                        border: "1px solid rgba(69, 137, 255, 0.35)",
                      }}
                    >
                      {item.mechanism}
                    </span>
                  </td>
                  <td className="truncate whitespace-nowrap px-4 py-3 font-mono text-xs" style={{ color: "var(--text-secondary)" }} title={item.scope}>
                    {item.scope}
                  </td>
                  <td className="px-4 py-3">
                    <div
                      className="truncate font-mono text-xs"
                      style={{ color: "var(--text-secondary)" }}
                      title={item.command}
                    >
                      {item.command}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge status={item.risk_level} />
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
