import { useCallback, useEffect, useMemo, useState } from "react";
import { Search, X } from "lucide-react";
import type { FindingDetail } from "../components/DetailDrawer";
import { StatusBadge } from "../components/StatusBadge";
import { subscribeCacheClear } from "../lib/cache";
import { listIncidents, updateIncidentStatus } from "../lib/tauri";
import type { Incident, IncidentStatus } from "../types/security";

interface IncidentsProps {
  onOpenFinding: (finding: FindingDetail) => void;
  onChanged?: () => void;
}

type IncidentFilter = "all" | IncidentStatus;

export function Incidents({ onOpenFinding, onChanged }: IncidentsProps) {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [filter, setFilter] = useState<IncidentFilter>("all");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback((silent = false) => {
    if (!silent) setLoading(true);
    listIncidents()
      .then((data) => {
        setIncidents(data);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => {
        if (!silent) setLoading(false);
      });
  }, []);

  useEffect(() => {
    load(false);
    return subscribeCacheClear(() => load(true));
  }, [load]);

  const setStatus = async (id: number, status: IncidentStatus) => {
    try {
      await updateIncidentStatus(id, status);
      load(true);
      onChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const counts = useMemo(() => {
    let open = 0;
    let ack = 0;
    let resolved = 0;
    for (const i of incidents) {
      if (i.status === "open") open++;
      else if (i.status === "acknowledged") ack++;
      else resolved++;
    }
    return { all: incidents.length, open, ack, resolved };
  }, [incidents]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (filter !== "all" && inc.status !== filter) return false;
      if (!q) return true;
      return (
        inc.title.toLowerCase().includes(q) ||
        inc.summary.toLowerCase().includes(q) ||
        inc.evidence.toLowerCase().includes(q)
      );
    });
  }, [incidents, filter, query]);

  const selected = useMemo(
    () => filtered.find((i) => i.id === selectedId) ?? null,
    [filtered, selectedId],
  );

  if (loading) {
    return <div className="h-72 animate-pulse surface-card" />;
  }

  if (error) {
    return (
      <div className="surface-card p-4 text-sm" style={{ color: "var(--status-critical-text)" }}>
        {error}
      </div>
    );
  }

  if (incidents.length === 0) {
    return (
      <div className="surface-card p-8 text-center text-sm" style={{ color: "var(--text-muted)" }}>
        No correlated incidents detected. Click Run Scan to evaluate rules.
      </div>
    );
  }

  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-4">
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3">
        <div className="segmented-track" role="tablist" aria-label="Incident filter">
          <button
            type="button"
            role="tab"
            aria-selected={filter === "all"}
            onClick={() => setFilter("all")}
            className={`segmented-btn ${filter === "all" ? "segmented-btn-active" : ""}`}
          >
            All ({counts.all})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={filter === "open"}
            onClick={() => setFilter("open")}
            className={`segmented-btn ${filter === "open" ? "segmented-btn-active" : ""}`}
          >
            Open ({counts.open})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={filter === "acknowledged"}
            onClick={() => setFilter("acknowledged")}
            className={`segmented-btn ${filter === "acknowledged" ? "segmented-btn-active" : ""}`}
          >
            Acknowledged ({counts.ack})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={filter === "resolved"}
            onClick={() => setFilter("resolved")}
            className={`segmented-btn ${filter === "resolved" ? "segmented-btn-active" : ""}`}
          >
            Resolved ({counts.resolved})
          </button>
        </div>

        <div className="relative">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
            style={{ color: "var(--text-muted)" }}
            aria-hidden="true"
          />
          <input
            type="text"
            aria-label="Search incidents"
            placeholder="Search incidents or evidence..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="pill-input w-60 pl-8 pr-3 text-xs focus:outline-none"
          />
        </div>
      </div>

      <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 lg:grid-cols-12">
        <div className={selected ? "flex min-h-0 flex-col lg:col-span-8" : "flex min-h-0 flex-col lg:col-span-12"}>
          <div className="table-shell min-h-0 flex-1">
            <table className="w-full table-fixed text-left text-[13px]">
              <thead>
                <tr>
                  <th className="w-[50%] px-4 py-2.5">Incident</th>
                  <th className="w-[15%] px-4 py-2.5">Severity</th>
                  <th className="w-[15%] px-4 py-2.5">Status</th>
                  <th className="w-[20%] px-4 py-2.5">Updated</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((inc) => {
                  const active = inc.id === selected?.id;
                  return (
                    <tr
                      key={inc.id}
                      onClick={() => setSelectedId(inc.id)}
                      className="cursor-pointer"
                      style={{
                        background: active ? "var(--bg-row-selected)" : undefined,
                      }}
                    >
                      <td className="px-4 py-2.5">
                        <div className="truncate font-medium" style={{ color: "var(--text-primary)" }} title={inc.summary || inc.title}>
                          {inc.title}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 whitespace-nowrap">
                        <StatusBadge status={inc.severity} />
                      </td>
                      <td className="px-4 py-2.5 whitespace-nowrap">
                        <StatusBadge status={inc.status} />
                      </td>
                      <td
                        className="truncate px-4 py-2.5 font-mono text-xs tabular-nums whitespace-nowrap"
                        style={{ color: "var(--text-muted)" }}
                        title={inc.updated_at}
                      >
                        {inc.updated_at}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {selected && (
          <aside className="surface-card lg:col-span-4 min-h-0 space-y-4 overflow-y-auto p-5">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <h2 className="text-[16px] font-bold leading-snug">{selected.title}</h2>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  <StatusBadge status={selected.severity} />
                  <StatusBadge status={selected.status} />
                </div>
              </div>
              <button
                type="button"
                aria-label="Close inspector"
                onClick={() => setSelectedId(null)}
                className="icon-btn-circle shrink-0"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>

            <p className="text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              {selected.summary}
            </p>

            <div
              className="space-y-2 pt-3 text-xs"
              style={{ borderTop: "1px solid var(--border-subtle)" }}
            >
              <div className="flex justify-between gap-2">
                <span style={{ color: "var(--text-muted)" }}>Confidence</span>
                <span className="font-medium capitalize">{selected.confidence}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span style={{ color: "var(--text-muted)" }}>Updated</span>
                <span className="font-mono tabular-nums" style={{ color: "var(--text-secondary)" }}>
                  {selected.updated_at}
                </span>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs font-semibold" style={{ color: "var(--text-muted)" }}>
                Evidence
              </div>
              <pre
                className="inset-box max-h-32 overflow-auto p-3 font-mono text-xs whitespace-pre-wrap break-all"
                style={{ color: "var(--text-secondary)" }}
              >
                {selected.evidence}
              </pre>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs font-semibold" style={{ color: "var(--text-muted)" }}>
                Recommendation
              </div>
              <p className="text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                {selected.recommendation}
              </p>
            </div>

            <div className="flex flex-col gap-2 pt-1">
              {selected.status === "open" && (
                <button
                  type="button"
                  onClick={() => setStatus(selected.id, "acknowledged")}
                  className="btn-secondary h-[32px] w-full cursor-pointer text-xs font-medium"
                >
                  Acknowledge Incident
                </button>
              )}
              {selected.status !== "resolved" && (
                <button
                  type="button"
                  onClick={() => setStatus(selected.id, "resolved")}
                  className="btn-primary h-[32px] w-full cursor-pointer text-xs"
                >
                  Resolve Incident
                </button>
              )}
              <button
                type="button"
                onClick={() =>
                  onOpenFinding({
                    title: selected.title,
                    status: selected.severity,
                    category: `Incident (${selected.status})`,
                    whatFound: selected.summary,
                    observedAt: selected.updated_at,
                    whyItMatters: "Triggered by deterministic local rule correlation.",
                    evidence: selected.evidence,
                    confidence: selected.confidence,
                    limitations: "Local rule evidence only; inspect context before changing state.",
                    recommendation: selected.recommendation,
                  })
                }
                className="btn-secondary h-[32px] w-full cursor-pointer text-xs font-medium"
              >
                Open Full Drawer
              </button>
            </div>
          </aside>
        )}
      </div>
    </div>
  );
}
