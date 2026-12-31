import { useCallback, useDeferredValue, useEffect, useMemo, useState } from "react";
import { ToggleSwitch } from "../components/ToggleSwitch";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  FolderOpen,
  Info,
  Layers,
  Plus,
  Power,
  PowerOff,
  RefreshCw,
  Search,
  Trash2,
  X,
} from "lucide-react";
import type { RemediationPreview } from "../components/RemediationModal";
import { StatusBadge } from "../components/StatusBadge";
import {
  addStartupItem,
  deleteStartupItem,
  listPersistenceItems,
  openItemLocation,
  toggleStartupItem,
} from "../lib/tauri";
import type { PersistenceItem } from "../types/security";

interface PersistenceProps {
  onRequestRemediation?: (preview: RemediationPreview) => void;
  onToast?: (msg: string) => void;
}

export function Persistence({ onRequestRemediation, onToast }: PersistenceProps) {
  const [items, setItems] = useState<PersistenceItem[]>([]);
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [statusFilter, setStatusFilter] = useState<"all" | "enabled" | "disabled">("all");
  const [mechFilter, setMechFilter] = useState<string>("All");
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [showAdd, setShowAdd] = useState(false);
  const [newName, setNewName] = useState("");
  const [newCmd, setNewCmd] = useState("");
  const [newScope, setNewScope] = useState<"HKCU" | "HKLM">("HKCU");
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [sortCol, setSortCol] = useState<"name" | "publisher" | "location" | "impact" | "status">("name");
  const [sortAsc, setSortAsc] = useState(true);
  const [detailItem, setDetailItem] = useState<PersistenceItem | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    setLoading(true);
    listPersistenceItems()
      .then((data) => {
        setItems(data);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const stats = useMemo(() => {
    let enabled = 0;
    let disabled = 0;
    let highImpact = 0;
    for (const item of items) {
      if (item.enabled) enabled += 1;
      else disabled += 1;
      if (item.impact === "high") highImpact += 1;
    }
    return { total: items.length, enabled, disabled, highImpact };
  }, [items]);

  const mechanisms = useMemo(() => {
    const set = new Set(items.map((i) => i.mechanism));
    return ["All", ...Array.from(set).sort()];
  }, [items]);

  const filtered = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase();
    const list = items.filter((i) => {
      if (statusFilter === "enabled" && !i.enabled) return false;
      if (statusFilter === "disabled" && i.enabled) return false;
      if (mechFilter !== "All" && i.mechanism !== mechFilter) return false;
      if (!q) return true;
      return (
        i.name.toLowerCase().includes(q) ||
        i.command.toLowerCase().includes(q) ||
        i.publisher.toLowerCase().includes(q) ||
        i.location_label.toLowerCase().includes(q)
      );
    });
    const dir = sortAsc ? 1 : -1;
    return [...list].sort((a, b) => {
      switch (sortCol) {
        case "publisher":
          return a.publisher.localeCompare(b.publisher) * dir;
        case "location":
          return a.location_label.localeCompare(b.location_label) * dir;
        case "impact":
          return a.impact.localeCompare(b.impact) * dir;
        case "status":
          return (Number(a.enabled) - Number(b.enabled)) * dir;
        default:
          return a.name.localeCompare(b.name) * dir;
      }
    });
  }, [items, deferredQuery, statusFilter, mechFilter, sortCol, sortAsc]);

  const toggleSort = (col: typeof sortCol) => {
    if (sortCol === col) setSortAsc((v) => !v);
    else {
      setSortCol(col);
      setSortAsc(true);
    }
  };

  const toggleSelectAll = () => {
    if (selectedIds.size === filtered.length && filtered.length > 0) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(filtered.map((i) => i.id)));
    }
  };

  const handleRemoveSelected = () => {
    const targets = filtered.filter((i) => selectedIds.has(i.id));
    if (targets.length === 0) return;
    const run = async () => {
      let removed = 0;
      for (const t of targets) {
        try {
          await deleteStartupItem(t);
          removed += 1;
        } catch {
          // continue removing remaining items
        }
      }
      setSelectedIds(new Set());
      onToast?.(`Removed ${removed} of ${targets.length} startup item(s).`);
      load();
    };
    if (!onRequestRemediation) {
      void run();
      return;
    }
    onRequestRemediation({
      title: `Remove ${targets.length} Startup Item(s)`,
      targetResource: `${targets.length} selected startup entries`,
      stateBefore: `${targets.length} selected entries configured.`,
      stateAfter: "Selected Registry Run / Startup Folder / Scheduled Task entries removed.",
      sideEffects: "Selected applications will no longer launch automatically at startup.",
      requiredPrivilege: "Standard user / Administrator for HKLM or System tasks",
      rollbackPlan: "Re-add entries manually via + Add App.",
      onApprove: run,
    });
  };

  const handleToggle = async (item: PersistenceItem) => {
    setBusyId(item.id);
    try {
      const msg = await toggleStartupItem(item, !item.enabled);
      setItems((prev) =>
        prev.map((x) => (x.id === item.id ? { ...x, enabled: !item.enabled } : x)),
      );
      onToast?.(msg);
    } catch (err) {
      onToast?.(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = (item: PersistenceItem) => {
    const runDelete = async () => {
      const msg = await deleteStartupItem(item);
      setItems((prev) => prev.filter((x) => x.id !== item.id));
      onToast?.(msg);
    };
    if (!onRequestRemediation) {
      void runDelete();
      return;
    }
    onRequestRemediation({
      title: `Remove Startup Item: ${item.name}`,
      targetResource: `${item.location_label} (${item.command})`,
      stateBefore: `Startup entry '${item.name}' is configured under ${item.scope}.`,
      stateAfter: "Startup entry is permanently removed.",
      sideEffects: "The application will no longer launch automatically at Windows sign-in.",
      requiredPrivilege: item.scope === "HKLM" || item.scope === "All Users" || item.scope === "System" ? "Administrator" : "Standard user",
      rollbackPlan: "Re-add the entry manually via + Add App if needed.",
      onApprove: runDelete,
    });
  };

  const handleBulkToggle = (enable: boolean) => {
    const candidates = filtered.filter(
      (i) => i.enabled !== enable && i.mechanism !== "Scheduled Task" && i.mechanism !== "Registry RunOnce",
    );
    if (candidates.length === 0) {
      onToast?.("No eligible Run/Startup Folder items to update.");
      return;
    }
    const runBulk = async () => {
      let ok = 0;
      for (const item of candidates) {
        try {
          await toggleStartupItem(item, enable);
          ok += 1;
        } catch {
          // continue remaining entries
        }
      }
      load();
      onToast?.(`${enable ? "Enabled" : "Disabled"} ${ok} of ${candidates.length} startup items.`);
    };
    if (!onRequestRemediation) {
      void runBulk();
      return;
    }
    onRequestRemediation({
      title: `${enable ? "Enable" : "Disable"} ${candidates.length} Startup Items`,
      targetResource: `${candidates.length} filtered Run/Startup Folder items`,
      stateBefore: `${candidates.length} items currently ${enable ? "disabled" : "enabled"}.`,
      stateAfter: `All selected Run/Startup Folder items set to ${enable ? "enabled" : "disabled"}.`,
      sideEffects: "Scheduled Tasks are skipped for safety.",
      requiredPrivilege: "Standard user (HKCU) or Administrator (HKLM)",
      rollbackPlan: `Click ${enable ? "Disable All" : "Enable All"} to reverse.`,
      onApprove: runBulk,
    });
  };

  const handleAddSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const msg = await addStartupItem(newName, newCmd, newScope);
      setShowAdd(false);
      setNewName("");
      setNewCmd("");
      onToast?.(msg);
      load();
    } catch (err) {
      onToast?.(err instanceof Error ? err.message : String(err));
    }
  };

  if (loading) {
    return (
      <div className="surface-card flex h-64 items-center justify-center p-6 text-xs" style={{ color: "var(--text-muted)" }}>
        Loading startup apps...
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
      <div className="grid shrink-0 grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="surface-card flex items-center gap-3 p-3.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg" style={{ background: "var(--accent-soft)", color: "var(--accent-text)" }}>
            <Layers className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="font-mono text-lg font-semibold tabular-nums">{stats.total}</div>
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>Total Startup Apps</div>
          </div>
        </div>
        <div className="surface-card flex items-center gap-3 p-3.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg" style={{ background: "var(--status-secure-bg)", color: "var(--status-secure-text)" }}>
            <Power className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="font-mono text-lg font-semibold tabular-nums">{stats.enabled}</div>
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>Enabled</div>
          </div>
        </div>
        <div className="surface-card flex items-center gap-3 p-3.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg" style={{ background: "var(--status-warning-bg)", color: "var(--status-warning-text)" }}>
            <PowerOff className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="font-mono text-lg font-semibold tabular-nums">{stats.disabled}</div>
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>Disabled</div>
          </div>
        </div>
        <div className="surface-card flex items-center gap-3 p-3.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg" style={{ background: "var(--status-critical-bg)", color: "var(--status-critical-text)" }}>
            <AlertTriangle className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="font-mono text-lg font-semibold tabular-nums">{stats.highImpact}</div>
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>High Impact</div>
          </div>
        </div>
      </div>

      <div className="surface-card flex shrink-0 flex-wrap items-center justify-between gap-2.5 p-3">
        <div className="relative flex min-w-[220px] flex-1 items-center sm:max-w-sm">
          <Search className="pointer-events-none absolute left-3 h-3.5 w-3.5" style={{ color: "var(--text-muted)" }} aria-hidden="true" />
          <input
            type="text"
            aria-label="Search startup apps"
            placeholder="Search app name, command, or publisher..."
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
          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as "all" | "enabled" | "disabled")}
            className="inset-box min-h-[34px] px-2.5 text-xs focus:outline-none"
          >
            <option value="all">All Statuses</option>
            <option value="enabled">Enabled</option>
            <option value="disabled">Disabled</option>
          </select>

          <select
            aria-label="Filter by location"
            value={mechFilter}
            onChange={(e) => setMechFilter(e.target.value)}
            className="inset-box min-h-[34px] px-2.5 text-xs focus:outline-none"
          >
            {mechanisms.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => setShowAdd(true)}
            className="btn-primary inline-flex min-h-[34px] cursor-pointer items-center gap-1.5 rounded-lg px-3 text-xs font-medium"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Add App</span>
          </button>
          <button
            type="button"
            onClick={() => handleBulkToggle(true)}
            className="btn-secondary min-h-[34px] cursor-pointer rounded-lg px-2.5 text-xs"
          >
            Enable All
          </button>
          <button
            type="button"
            onClick={() => handleBulkToggle(false)}
            className="btn-secondary min-h-[34px] cursor-pointer rounded-lg px-2.5 text-xs"
          >
            Disable All
          </button>
          <button
            type="button"
            onClick={load}
            aria-label="Refresh startup apps"
            className="btn-secondary inline-flex min-h-[34px] cursor-pointer items-center justify-center rounded-lg px-2.5 text-xs"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
        {mechanisms.map((m) => {
          const count = m === "All" ? items.length : items.filter((i) => i.mechanism === m).length;
          const active = mechFilter === m;
          return (
            <button
              key={m}
              type="button"
              onClick={() => setMechFilter(m)}
              className={`cursor-pointer rounded-md px-2.5 py-1 text-xs font-medium ${
                active ? "btn-primary" : "btn-secondary"
              }`}
            >
              {m} ({count})
            </button>
          );
        })}
      </div>

      {selectedIds.size > 0 && (
        <div className="surface-card flex shrink-0 items-center justify-between gap-3 px-4 py-2 text-xs">
          <span style={{ color: "var(--text-secondary)" }}>
            {selectedIds.size} item(s) selected
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleRemoveSelected}
              className="btn-danger inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Remove Selected ({selectedIds.size})</span>
            </button>
            <button
              type="button"
              onClick={() => setSelectedIds(new Set())}
              className="btn-secondary cursor-pointer rounded-lg px-3 py-1.5 text-xs"
            >
              Clear Selection
            </button>
          </div>
        </div>
      )}

      {filtered.length === 0 ? (
        <div className="surface-card flex flex-1 items-center justify-center p-8 text-center text-sm" style={{ color: "var(--text-muted)" }}>
          No startup items match your filter.
        </div>
      ) : (
        <div className="table-shell min-h-0 flex-1">
          <table className="w-full table-fixed text-left text-sm">
            <thead>
              <tr>
                <th className="w-[4%] px-3 py-3">
                  <input
                    type="checkbox"
                    aria-label="Select all startup items"
                    checked={filtered.length > 0 && selectedIds.size === filtered.length}
                    onChange={toggleSelectAll}
                    className="cursor-pointer"
                  />
                </th>
                {(
                  [
                    ["name", "App Name", "w-[28%]"],
                    ["publisher", "Publisher", "w-[17%]"],
                    ["location", "Location", "w-[13%]"],
                    ["impact", "Impact", "w-[10%]"],
                    ["status", "Status", "w-[11%]"],
                  ] as const
                ).map(([key, label, width]) => (
                  <th key={key} className={`${width} px-4 py-3`}>
                    <button
                      type="button"
                      onClick={() => toggleSort(key)}
                      className="inline-flex cursor-pointer items-center gap-1 font-semibold hover:opacity-80"
                    >
                      <span>{label}</span>
                      {sortCol === key &&
                        (sortAsc ? (
                          <ArrowUp className="h-3 w-3" aria-hidden="true" />
                        ) : (
                          <ArrowDown className="h-3 w-3" aria-hidden="true" />
                        ))}
                    </button>
                  </th>
                ))}
                <th className="w-[17%] px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((item) => {
                const canToggle = item.mechanism !== "Registry RunOnce";
                const checked = selectedIds.has(item.id);
                return (
                  <tr key={item.id}>
                    <td className="px-3 py-2.5">
                      <input
                        type="checkbox"
                        aria-label={`Select ${item.name}`}
                        checked={checked}
                        onChange={() =>
                          setSelectedIds((prev) => {
                            const next = new Set(prev);
                            if (next.has(item.id)) next.delete(item.id);
                            else next.add(item.id);
                            return next;
                          })
                        }
                        className="cursor-pointer"
                      />
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-2">
                        <span className="truncate text-[13px] font-medium" title={item.name}>
                          {item.name}
                        </span>
                        {item.risk_level !== "low" && <StatusBadge status={item.risk_level} />}
                      </div>
                      <div className="truncate font-mono text-xs" style={{ color: "var(--text-muted)" }} title={item.command}>
                        {item.command}
                      </div>
                    </td>
                    <td className="truncate px-4 py-2.5 text-xs" style={{ color: "var(--text-secondary)" }} title={item.publisher}>
                      {item.publisher}
                    </td>
                    <td className="whitespace-nowrap px-4 py-2.5">
                      <span
                        className="inline-block rounded px-2 py-0.5 font-mono text-xs"
                        style={{
                          background: "var(--accent-soft)",
                          color: "var(--accent-text)",
                          border: "1px solid var(--border-subtle)",
                        }}
                      >
                        {item.location_label}
                      </span>
                    </td>
                    <td className="px-4 py-2.5">
                      <StatusBadge
                        status={item.impact === "high" ? "warning" : item.impact === "medium" ? "unknown" : "secure"}
                        label={item.impact}
                      />
                    </td>
                    <td className="px-4 py-2.5">
                      <ToggleSwitch
                        checked={item.enabled}
                        disabled={!canToggle || busyId === item.id}
                        ariaLabel={`Toggle ${item.name}`}
                        onChange={() => handleToggle(item)}
                        size="sm"
                      />
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          title="Startup item details"
                          aria-label={`Details for ${item.name}`}
                          onClick={() => setDetailItem(item)}
                          className="btn-secondary flex h-7 w-7 cursor-pointer items-center justify-center rounded-md"
                        >
                          <Info className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                        {item.target_path && (
                          <button
                            type="button"
                            title="Open file location"
                            aria-label={`Open folder for ${item.name}`}
                            onClick={() => openItemLocation(item.target_path!).catch((e) => onToast?.(String(e)))}
                            className="btn-secondary flex h-7 w-7 cursor-pointer items-center justify-center rounded-md"
                          >
                            <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        )}
                        <button
                          type="button"
                          title="Remove startup entry"
                          aria-label={`Remove ${item.name}`}
                          onClick={() => handleDelete(item)}
                          className="btn-danger flex h-7 w-7 cursor-pointer items-center justify-center rounded-md"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {detailItem && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <div className="surface-card w-full max-w-lg space-y-4 p-5">
            <div className="flex items-center justify-between">
              <div className="text-sm font-semibold">Startup Item Details</div>
              <button type="button" onClick={() => setDetailItem(null)} className="cursor-pointer" aria-label="Close details">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-2 text-xs">
              {(
                [
                  ["Name", detailItem.name],
                  ["Publisher", detailItem.publisher],
                  ["Location", `${detailItem.location_label} (${detailItem.scope})`],
                  ["Mechanism", detailItem.mechanism],
                  ["Impact", detailItem.impact],
                  ["Status", detailItem.enabled ? "Enabled" : "Disabled"],
                  ["Command", detailItem.command],
                  ["Target Path", detailItem.target_path ?? "N/A"],
                ] as const
              ).map(([k, v]) => (
                <div key={k} className="inset-box flex flex-col gap-0.5 px-3 py-2">
                  <span style={{ color: "var(--text-muted)" }}>{k}</span>
                  <span className="break-all font-mono" style={{ color: "var(--text-primary)" }}>{v}</span>
                </div>
              ))}
            </div>
            <div className="flex justify-end">
              <button type="button" onClick={() => setDetailItem(null)} className="btn-primary cursor-pointer rounded-lg px-3.5 py-1.5 text-xs font-medium">
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {showAdd && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <form onSubmit={handleAddSubmit} className="surface-card w-full max-w-md space-y-4 p-5">
            <div className="flex items-center justify-between">
              <div className="text-sm font-semibold">Add Startup Entry</div>
              <button type="button" onClick={() => setShowAdd(false)} className="cursor-pointer" aria-label="Close modal">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3 text-xs">
              <label className="block space-y-1">
                <span style={{ color: "var(--text-secondary)" }}>Entry Name</span>
                <input
                  required
                  type="text"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="e.g. MyApp"
                  className="inset-box w-full px-3 py-2 focus:outline-none"
                />
              </label>
              <label className="block space-y-1">
                <span style={{ color: "var(--text-secondary)" }}>Command / Executable Path</span>
                <input
                  required
                  type="text"
                  value={newCmd}
                  onChange={(e) => setNewCmd(e.target.value)}
                  placeholder='e.g. "C:\Program Files\MyApp\app.exe" --minimized'
                  className="inset-box w-full px-3 py-2 font-mono focus:outline-none"
                />
              </label>
              <label className="block space-y-1">
                <span style={{ color: "var(--text-secondary)" }}>Registry Scope</span>
                <select
                  value={newScope}
                  onChange={(e) => setNewScope(e.target.value as "HKCU" | "HKLM")}
                  className="inset-box w-full px-3 py-2 focus:outline-none"
                >
                  <option value="HKCU">Current User (HKCU)</option>
                  <option value="HKLM">All Users (HKLM - requires Admin)</option>
                </select>
              </label>
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setShowAdd(false)} className="btn-secondary cursor-pointer rounded-lg px-3 py-1.5 text-xs">
                Cancel
              </button>
              <button type="submit" className="btn-primary cursor-pointer rounded-lg px-3 py-1.5 text-xs font-medium">
                Save Entry
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
