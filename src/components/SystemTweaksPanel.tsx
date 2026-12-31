import { useCallback, useDeferredValue, useEffect, useMemo, useState } from "react";
import { RefreshCw, Search, ShieldAlert } from "lucide-react";
import { getCached, setCached } from "../lib/cache";
import { listSystemTweaks, setSystemTweak } from "../lib/tauri";
import { ToggleSwitch } from "./ToggleSwitch";
import type { SystemTweakItem } from "../types/maintenance";

interface SystemTweaksPanelProps {
  section: "privacy" | "features" | "optimize";
  isAdmin: boolean;
  onToast: (msg: string) => void;
}

export function SystemTweaksPanel({ section, isAdmin, onToast }: SystemTweaksPanelProps) {
  const cacheKey = `tweaks:${section}`;
  const [items, setItems] = useState<SystemTweakItem[]>(() => getCached<SystemTweakItem[]>(cacheKey) ?? []);
  const [loading, setLoading] = useState(() => getCached<SystemTweakItem[]>(cacheKey) === undefined);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [groupFilter, setGroupFilter] = useState<string>("All");

  const load = useCallback((silent = false) => {
    if (!silent) setLoading(true);
    listSystemTweaks(section)
      .then((data) => {
        setItems(data);
        setCached(cacheKey, data);
      })
      .catch((err) => onToast(err instanceof Error ? err.message : String(err)))
      .finally(() => {
        if (!silent) setLoading(false);
      });
  }, [cacheKey, section, onToast]);

  useEffect(() => {
    const cached = getCached<SystemTweakItem[]>(cacheKey);
    if (cached) {
      setItems(cached);
      setLoading(false);
      load(true);
    } else {
      load(false);
    }
  }, [cacheKey, load]);

  const groups = useMemo(() => {
    const unique = Array.from(new Set(items.map((i) => i.group)));
    return ["All", ...unique];
  }, [items]);

  const filtered = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase();
    return items.filter((item) => {
      if (groupFilter !== "All" && item.group !== groupFilter) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q) ||
        item.group.toLowerCase().includes(q)
      );
    });
  }, [items, groupFilter, deferredQuery]);

  const enabledCount = useMemo(() => items.filter((i) => i.enabled).length, [items]);

  const handleToggle = async (item: SystemTweakItem) => {
    if (item.requires_admin && !isAdmin) {
      onToast("Administrator privileges required for this policy tweak.");
      return;
    }
    const prevState = item.enabled;
    const nextState = !prevState;
    setBusyId(item.id);
    setItems((prev) => {
      const updated = prev.map((x) => (x.id === item.id ? { ...x, enabled: nextState } : x));
      setCached(cacheKey, updated);
      return updated;
    });
    try {
      const msg = await setSystemTweak(item.id, nextState);
      onToast(msg);
    } catch (err) {
      setItems((prev) => {
        const reverted = prev.map((x) => (x.id === item.id ? { ...x, enabled: prevState } : x));
        setCached(cacheKey, reverted);
        return reverted;
      });
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  };

  if (loading && items.length === 0) {
    return <div className="h-64 animate-pulse surface-card" />;
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2.5">
        <div className="relative min-w-[220px] flex-1 max-w-sm">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
            style={{ color: "var(--text-muted)" }}
            aria-hidden="true"
          />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={`Search ${items.length} ${section} toggles...`}
            className="w-full rounded-lg border py-1.5 pl-8 pr-3 text-xs outline-none"
            style={{
              backgroundColor: "var(--surface-input)",
              borderColor: "var(--border-subtle)",
              color: "var(--text-primary)",
            }}
          />
        </div>

        <div className="flex items-center gap-2 text-xs" style={{ color: "var(--text-muted)" }}>
          <span className="font-mono">
            {enabledCount} / {items.length} active
          </span>
          <button
            type="button"
            onClick={() => load(false)}
            className="btn-secondary inline-flex h-[32px] cursor-pointer items-center gap-1.5 rounded-full px-3 text-xs font-medium"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
        {groups.map((grp) => {
          const active = groupFilter === grp;
          return (
            <button
              key={grp}
              type="button"
              onClick={() => setGroupFilter(grp)}
              className={`cursor-pointer rounded-full px-2.5 py-1 text-[11px] font-medium transition-colors ${
                active ? "btn-primary" : "btn-secondary"
              }`}
            >
              {grp}
            </button>
          );
        })}
      </div>

      <div className="grid-natural grid min-h-0 flex-1 grid-cols-1 gap-2.5 overflow-y-auto pr-1 md:grid-cols-2">
        {filtered.map((item) => {
          const isBusy = busyId === item.id;
          return (
            <div
              key={item.id}
              className="surface-card flex items-center justify-between gap-3 p-3.5"
            >
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium">{item.name}</span>
                  {item.requires_admin && (
                    <span
                      className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[10px]"
                      style={{
                        backgroundColor: "var(--status-warning-bg)",
                        color: "var(--status-warning-text)",
                      }}
                    >
                      <ShieldAlert className="h-2.5 w-2.5" aria-hidden="true" />
                      Admin
                    </span>
                  )}
                </div>
                <p className="text-xs leading-relaxed" style={{ color: "var(--text-muted)" }}>
                  {item.description}
                </p>
                <div className="font-mono text-[11px]" style={{ color: "var(--text-secondary)" }}>
                  {item.group}
                </div>
              </div>

              <ToggleSwitch
                checked={item.enabled}
                disabled={isBusy}
                ariaLabel={item.name}
                onChange={() => handleToggle(item)}
                size="md"
                checkedBg="var(--accent-bg, var(--status-secure-text))"
                uncheckedBg="var(--surface-elevated)"
                uncheckedBorder="var(--border-subtle)"
              />
            </div>
          );
        })}
        {filtered.length === 0 && (
          <div
            className="surface-card col-span-full py-10 text-center text-xs"
            style={{ color: "var(--text-muted)" }}
          >
            No {section} toggles match the current filter.
          </div>
        )}
      </div>
    </div>
  );
}
