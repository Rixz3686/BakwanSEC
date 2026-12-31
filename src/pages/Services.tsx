import { useCallback, useDeferredValue, useEffect, useMemo, useState } from "react";
import { ArrowDown, ArrowUp, Cog, Play, RefreshCw, RotateCw, Search, Square, X } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { getCached, invalidateCache, setCached } from "../lib/cache";
import {
  controlWindowsService,
  listWindowsServices,
  setServiceStartupType,
} from "../lib/tauri";
import type { WindowsServiceInfo } from "../types/maintenance";

interface ServicesProps {
  isAdmin: boolean;
  onToast: (msg: string) => void;
}

export function Services({ isAdmin, onToast }: ServicesProps) {
  const [services, setServices] = useState<WindowsServiceInfo[]>(() => getCached<WindowsServiceInfo[]>("services_list", 30_000) ?? []);
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [statusFilter, setStatusFilter] = useState<"all" | "Running" | "Stopped" | "Automatic" | "Manual" | "Disabled">("all");
  const [sortCol, setSortCol] = useState<"name" | "status" | "startup">("name");
  const [sortAsc, setSortAsc] = useState(true);
  const [loading, setLoading] = useState(() => getCached<WindowsServiceInfo[]>("services_list", 30_000) === undefined);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback((silent = false) => {
    if (!silent) setLoading(true);
    listWindowsServices()
      .then((data) => {
        setServices(data);
        setCached("services_list", data);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => {
        if (!silent) setLoading(false);
      });
  }, []);

  useEffect(() => {
    const cached = getCached<WindowsServiceInfo[]>("services_list", 30_000);
    load(Boolean(cached));
  }, [load]);

  const stats = useMemo(() => {
    let running = 0;
    let stopped = 0;
    for (const s of services) {
      if (s.status === "Running") running += 1;
      else if (s.status === "Stopped") stopped += 1;
    }
    return { total: services.length, running, stopped };
  }, [services]);

  const filtered = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase();
    const list = services.filter((s) => {
      if (statusFilter === "Running" || statusFilter === "Stopped") {
        if (s.status !== statusFilter) return false;
      } else if (statusFilter !== "all" && s.startup_type !== statusFilter) {
        return false;
      }
      if (!q) return true;
      return (
        s.name.toLowerCase().includes(q) ||
        s.display_name.toLowerCase().includes(q) ||
        s.description.toLowerCase().includes(q)
      );
    });
    const dir = sortAsc ? 1 : -1;
    return [...list].sort((a, b) => {
      switch (sortCol) {
        case "status":
          return a.status.localeCompare(b.status) * dir;
        case "startup":
          return a.startup_type.localeCompare(b.startup_type) * dir;
        default:
          return a.display_name.localeCompare(b.display_name) * dir;
      }
    });
  }, [services, deferredQuery, statusFilter, sortCol, sortAsc]);

  const toggleSort = (col: typeof sortCol) => {
    if (sortCol === col) setSortAsc((v) => !v);
    else {
      setSortCol(col);
      setSortAsc(true);
    }
  };

  const handleControl = async (name: string, action: "start" | "stop" | "restart") => {
    setBusyKey(`${name}:${action}`);
    try {
      const msg = await controlWindowsService(name, action);
      invalidateCache("services_list");
      onToast(msg);
      load(true);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  const handleStartupChange = async (name: string, startupType: string) => {
    setBusyKey(`${name}:startup`);
    try {
      const msg = await setServiceStartupType(name, startupType);
      setServices((prev) => {
        const updated = prev.map((s) => (s.name === name ? { ...s, startup_type: startupType } : s));
        setCached("services_list", updated);
        return updated;
      });
      onToast(msg);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  };

  if (loading && services.length === 0) {
    return <div className="h-64 animate-pulse surface-card" />;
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
      {!isAdmin && (
        <div
          className="surface-card shrink-0 px-4 py-2.5 text-xs"
          style={{ borderColor: "var(--status-warning-border)", color: "var(--status-warning-text)" }}
        >
          Starting, stopping, or changing startup type for Windows services requires Administrator privileges.
        </div>
      )}

      <div className="grid shrink-0 grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="surface-card flex items-center gap-3 p-3.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg" style={{ background: "var(--accent-soft)", color: "var(--accent-text)" }}>
            <Cog className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="font-mono text-lg font-semibold tabular-nums">{stats.total}</div>
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>Total Services</div>
          </div>
        </div>
        <div className="surface-card flex items-center gap-3 p-3.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg" style={{ background: "var(--status-secure-bg)", color: "var(--status-secure-text)" }}>
            <Play className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="font-mono text-lg font-semibold tabular-nums">{stats.running}</div>
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>Running Services</div>
          </div>
        </div>
        <div className="surface-card flex items-center gap-3 p-3.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg" style={{ background: "var(--status-warning-bg)", color: "var(--status-warning-text)" }}>
            <Square className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="font-mono text-lg font-semibold tabular-nums">{stats.stopped}</div>
            <div className="text-xs" style={{ color: "var(--text-muted)" }}>Stopped Services</div>
          </div>
        </div>
      </div>

      <div className="surface-card flex shrink-0 flex-wrap items-center justify-between gap-2.5 p-3">
        <div className="relative flex min-w-[240px] flex-1 items-center sm:max-w-md">
          <Search className="pointer-events-none absolute left-3 h-3.5 w-3.5" style={{ color: "var(--text-muted)" }} aria-hidden="true" />
          <input
            type="text"
            aria-label="Search services"
            placeholder="Search service name or description..."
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

        <div className="flex items-center gap-2">
          <select
            aria-label="Filter service status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as typeof statusFilter)}
            className="inset-box min-h-[34px] px-2.5 text-xs focus:outline-none"
          >
            <option value="all">All ({services.length})</option>
            <option value="Running">Running ({stats.running})</option>
            <option value="Stopped">Stopped ({stats.stopped})</option>
            <option value="Automatic">Automatic</option>
            <option value="Manual">Manual</option>
            <option value="Disabled">Disabled</option>
          </select>

          <button
            type="button"
            onClick={() => load(false)}
            className="btn-secondary inline-flex min-h-[34px] cursor-pointer items-center gap-1.5 rounded-lg px-3 text-xs font-medium"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Refresh ({filtered.length})</span>
          </button>
        </div>
      </div>

      <div className="table-shell min-h-0 flex-1">
        <table className="w-full table-fixed text-left text-sm">
          <thead>
            <tr>
              <th className="w-[44%] px-4 py-3">
                <button type="button" onClick={() => toggleSort("name")} className="inline-flex cursor-pointer items-center gap-1 font-semibold hover:opacity-80">
                  <span>Service Name</span>
                  {sortCol === "name" && (sortAsc ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />)}
                </button>
              </th>
              <th className="w-[14%] px-4 py-3">
                <button type="button" onClick={() => toggleSort("status")} className="inline-flex cursor-pointer items-center gap-1 font-semibold hover:opacity-80">
                  <span>Status</span>
                  {sortCol === "status" && (sortAsc ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />)}
                </button>
              </th>
              <th className="w-[18%] px-4 py-3">
                <button type="button" onClick={() => toggleSort("startup")} className="inline-flex cursor-pointer items-center gap-1 font-semibold hover:opacity-80">
                  <span>Startup</span>
                  {sortCol === "startup" && (sortAsc ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />)}
                </button>
              </th>
              <th className="w-[24%] px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((s) => {
              const isRunning = s.status === "Running";
              const isStopped = s.status === "Stopped";
              const busy = busyKey?.startsWith(`${s.name}:`) ?? false;
              const startupVal =
                s.startup_type === "Automatic" || s.startup_type === "Manual" || s.startup_type === "Disabled"
                  ? s.startup_type
                  : "Manual";
              return (
                <tr key={s.name}>
                  <td className="px-4 py-2.5">
                    <div className="truncate text-[13px] font-medium" title={s.description || s.display_name}>
                      {s.display_name}
                    </div>
                    <div className="truncate font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                      {s.name}
                    </div>
                  </td>
                  <td className="px-4 py-2.5">
                    <StatusBadge
                      status={isRunning ? "secure" : isStopped ? "unknown" : "warning"}
                      label={s.status}
                    />
                  </td>
                  <td className="px-4 py-2.5">
                    <select
                      aria-label={`Startup type for ${s.display_name}`}
                      disabled={busy}
                      value={startupVal}
                      onChange={(e) => handleStartupChange(s.name, e.target.value)}
                      className="inset-box min-h-[30px] w-full max-w-[130px] px-2 text-xs focus:outline-none disabled:opacity-50"
                    >
                      <option value="Automatic">Automatic</option>
                      <option value="Manual">Manual</option>
                      <option value="Disabled">Disabled</option>
                    </select>
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        title="Start service"
                        aria-label={`Start ${s.display_name}`}
                        disabled={busy || isRunning}
                        onClick={() => handleControl(s.name, "start")}
                        className="btn-secondary flex h-7 w-7 cursor-pointer items-center justify-center rounded-md disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        <Play className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        title="Stop service"
                        aria-label={`Stop ${s.display_name}`}
                        disabled={busy || isStopped}
                        onClick={() => handleControl(s.name, "stop")}
                        className="btn-secondary flex h-7 w-7 cursor-pointer items-center justify-center rounded-md disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        <Square className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        title="Restart service"
                        aria-label={`Restart ${s.display_name}`}
                        disabled={busy || !isRunning}
                        onClick={() => handleControl(s.name, "restart")}
                        className="btn-secondary flex h-7 w-7 cursor-pointer items-center justify-center rounded-md disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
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
