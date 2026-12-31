import { useCallback, useDeferredValue, useEffect, useMemo, useState } from "react";
import { FileCheck2, FolderTree, RefreshCw, Search, ShieldAlert, Trash2, X } from "lucide-react";
import type { RemediationPreview } from "../components/RemediationModal";
import { listWindowsPolicies, removeWindowsPolicies } from "../lib/tauri";
import type { PolicyEntry } from "../types/maintenance";

interface PoliciesProps {
  isAdmin: boolean;
  onRequestRemediation: (preview: RemediationPreview) => void;
  onToast: (msg: string) => void;
}

export function Policies({ isAdmin, onRequestRemediation, onToast }: PoliciesProps) {
  const [policies, setPolicies] = useState<PolicyEntry[]>([]);
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [catFilter, setCatFilter] = useState<string>("All");
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    setLoading(true);
    listWindowsPolicies()
      .then((data) => {
        setPolicies(data);
        setSelectedIds(new Set());
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const stats = useMemo(() => {
    let hklm = 0;
    let hkcu = 0;
    const cats = new Set<string>();
    for (const p of policies) {
      if (p.hive === "HKLM") hklm += 1;
      else hkcu += 1;
      cats.add(p.category);
    }
    return { total: policies.length, hklm, hkcu, categories: cats.size };
  }, [policies]);

  const categories = useMemo(() => {
    const map = new Map<string, number>();
    for (const p of policies) {
      map.set(p.category, (map.get(p.category) ?? 0) + 1);
    }
    return [
      { name: "All", count: policies.length },
      ...Array.from(map.entries())
        .sort((a, b) => a[0].localeCompare(b[0]))
        .map(([name, count]) => ({ name, count })),
    ];
  }, [policies]);

  const filtered = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase();
    return policies.filter((p) => {
      if (catFilter !== "All" && p.category !== catFilter) return false;
      if (!q) return true;
      return (
        p.value_name.toLowerCase().includes(q) ||
        p.registry_path.toLowerCase().includes(q) ||
        p.category.toLowerCase().includes(q) ||
        p.value_data.toLowerCase().includes(q)
      );
    });
  }, [policies, deferredQuery, catFilter]);

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const allFilteredSelected =
    filtered.length > 0 && filtered.every((p) => selectedIds.has(p.id));

  const toggleSelectAllFiltered = () => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allFilteredSelected) {
        for (const p of filtered) next.delete(p.id);
      } else {
        for (const p of filtered) next.add(p.id);
      }
      return next;
    });
  };

  const requestRemoval = (targets: PolicyEntry[], label: string) => {
    if (targets.length === 0) return;
    onRequestRemediation({
      title: `Remove ${targets.length} Group Policy Entries (${label})`,
      targetResource: `${targets.length} Registry policy value(s)`,
      stateBefore: `${targets.length} configured policy values present in HKLM/HKCU.`,
      stateAfter: "Selected policy values deleted after JSON backup is written.",
      sideEffects: "Windows or browser policies revert to default unmanaged behavior.",
      requiredPrivilege: targets.some((t) => t.hive === "HKLM") ? "Administrator" : "Standard user",
      rollbackPlan: "Restore values from the generated JSON backup in app data directory.",
      onApprove: async () => {
        const res = await removeWindowsPolicies(targets);
        onToast(
          `Removed ${res.removed_count} policy value(s)${res.errors.length ? ` (${res.errors.length} failed)` : ""}.`,
        );
        load();
      },
    });
  };

  if (loading && policies.length === 0) {
    return <div className="h-64 animate-pulse surface-card" />;
  }

  if (error) {
    return (
      <div className="surface-card p-4 text-sm" style={{ color: "var(--status-critical-text)" }}>
        {error}
      </div>
    );
  }

  const selectedList = policies.filter((p) => selectedIds.has(p.id));

  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-4">
      {!isAdmin && (
        <div
          className="surface-card shrink-0 px-4 py-2.5 text-xs"
          style={{ borderColor: "var(--status-warning-border)", color: "var(--status-warning-text)" }}
        >
          Removing HKLM policies requires Administrator privileges.
        </div>
      )}

      <div className="grid shrink-0 grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="surface-card flex items-center gap-3 p-3.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg" style={{ background: "var(--accent-soft)", color: "var(--accent-text)" }}>
            <FileCheck2 className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="font-mono text-lg font-semibold tabular-nums">{stats.total}</div>
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>Configured Policies</div>
          </div>
        </div>
        <div className="surface-card flex items-center gap-3 p-3.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg" style={{ background: "var(--accent-soft)", color: "var(--accent-text)" }}>
            <ShieldAlert className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="font-mono text-lg font-semibold tabular-nums">{stats.hklm}</div>
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>HKLM (Machine)</div>
          </div>
        </div>
        <div className="surface-card flex items-center gap-3 p-3.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg" style={{ background: "var(--accent-soft)", color: "var(--accent-text)" }}>
            <FolderTree className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="font-mono text-lg font-semibold tabular-nums">{stats.hkcu}</div>
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>HKCU (User)</div>
          </div>
        </div>
        <div className="surface-card flex items-center gap-3 p-3.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg" style={{ background: "var(--accent-soft)", color: "var(--accent-text)" }}>
            <FolderTree className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="font-mono text-lg font-semibold tabular-nums">{stats.categories}</div>
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>Categories</div>
          </div>
        </div>
      </div>

      <div className="surface-card flex shrink-0 flex-col gap-2.5 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="relative flex min-w-[240px] flex-1 items-center sm:max-w-md">
            <Search className="pointer-events-none absolute left-3 h-3.5 w-3.5" style={{ color: "var(--text-muted)" }} aria-hidden="true" />
            <input
              type="text"
              aria-label="Search policies"
              placeholder="Search policy name, path, or value..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="inset-box min-h-[34px] w-full pl-9 pr-8 text-xs focus:outline-none"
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

          <div className="flex flex-wrap items-center gap-2">
            {selectedList.length > 0 && (
              <button
                type="button"
                onClick={() => requestRemoval(selectedList, "Selected")}
                className="btn-danger inline-flex min-h-[34px] cursor-pointer items-center gap-1.5 rounded-lg px-3 text-xs font-medium"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Remove Selected ({selectedList.length})</span>
              </button>
            )}
            <button
              type="button"
              disabled={filtered.length === 0}
              onClick={() => requestRemoval(filtered, catFilter)}
              className="btn-secondary inline-flex min-h-[34px] cursor-pointer items-center gap-1.5 rounded-lg px-3 text-xs font-medium disabled:opacity-40"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Remove Filtered ({filtered.length})</span>
            </button>
            <button
              type="button"
              disabled={policies.length === 0}
              onClick={() => requestRemoval(policies, "All")}
              className="btn-danger inline-flex min-h-[34px] cursor-pointer items-center gap-1.5 rounded-lg px-3 text-xs font-medium disabled:opacity-40"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Remove All ({policies.length})</span>
            </button>
            <button
              type="button"
              onClick={load}
              className="btn-secondary inline-flex min-h-[34px] cursor-pointer items-center gap-1.5 rounded-lg px-2.5 text-xs"
              aria-label="Refresh policies"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {categories.map((c) => (
            <div key={c.name} className="inline-flex items-center gap-1">
              <button
                type="button"
                onClick={() => setCatFilter(c.name)}
                className={`cursor-pointer rounded-md px-2.5 py-1 text-xs font-medium ${
                  catFilter === c.name ? "btn-primary" : "btn-secondary"
                }`}
              >
                {c.name} ({c.count})
              </button>
              {c.name !== "All" && (
                <button
                  type="button"
                  title={`Remove all in ${c.name}`}
                  aria-label={`Remove all policies in ${c.name}`}
                  onClick={() =>
                    requestRemoval(
                      policies.filter((p) => p.category === c.name),
                      c.name,
                    )
                  }
                  className="btn-secondary flex h-6 w-6 cursor-pointer items-center justify-center rounded-md text-xs hover:opacity-80"
                >
                  <Trash2 className="h-3 w-3" aria-hidden="true" />
                </button>
              )}
            </div>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="surface-card flex flex-1 items-center justify-center p-8 text-sm" style={{ color: "var(--text-muted)" }}>
          No configured policies found for this filter.
        </div>
      ) : (
        <div className="table-shell min-h-0 flex-1">
          <table className="w-full table-fixed text-left text-sm">
            <thead>
              <tr>
                <th className="w-[5%] px-4 py-3">
                  <input
                    type="checkbox"
                    aria-label="Select all filtered policies"
                    checked={allFilteredSelected}
                    onChange={toggleSelectAllFiltered}
                  />
                </th>
                <th className="w-[24%] px-4 py-3">Policy</th>
                <th className="w-[15%] px-4 py-3">Category</th>
                <th className="w-[36%] px-4 py-3">Registry Path</th>
                <th className="w-[12%] px-4 py-3">Value</th>
                <th className="w-[8%] px-4 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((p) => (
                <tr key={p.id}>
                  <td className="px-4 py-2.5">
                    <input
                      type="checkbox"
                      aria-label={`Select ${p.value_name}`}
                      checked={selectedIds.has(p.id)}
                      onChange={() => toggleSelect(p.id)}
                    />
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="truncate text-[13px] font-medium" title={p.value_name}>
                      {p.value_name}
                    </div>
                    <div className="font-mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                      {p.hive}
                    </div>
                  </td>
                  <td className="truncate px-4 py-2.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                    {p.category}
                  </td>
                  <td className="truncate px-4 py-2.5 font-mono text-xs" style={{ color: "var(--text-muted)" }} title={p.registry_path}>
                    {p.registry_path}
                  </td>
                  <td className="truncate px-4 py-2.5 font-mono text-xs" title={p.value_data}>
                    {p.value_data}
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    <button
                      type="button"
                      aria-label={`Remove ${p.value_name}`}
                      onClick={() => requestRemoval([p], p.value_name)}
                      className="btn-danger inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-md"
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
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
