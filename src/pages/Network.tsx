import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Check,
  ChevronDown,
  ChevronRight,
  Globe,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldBan,
  X,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import type { RemediationPreview } from "../components/RemediationModal";
import { NetworkToolsPanel } from "../components/NetworkToolsPanel";
import {
  applyManagedFirewallRule,
  getNetworkMonitorSnapshot,
  listManagedFirewallRules,
  rollbackManagedFirewallRule,
} from "../lib/tauri";
import { getWorldCountryPaths, MAP_H, MAP_W, projectEquirect } from "../lib/worldMap";
import type { ManagedFirewallRule, NetworkConnection } from "../types/security";

interface NetworkProps {
  active?: boolean;
  onRequestRemediation: (preview: RemediationPreview) => void;
  onToast: (msg: string) => void;
}

type ConnectionScope = "all" | "active" | "external" | "local" | "blocked";

interface TrackedEndpoint {
  key: string;
  protocol: string;
  local_address: string;
  local_port: number;
  remote_address: string;
  remote_port: number;
  state: string;
  pid: number;
  process_name: string;
  exe_path: string | null;
  is_local: boolean;
  region_label: string;
  lat: number | null;
  lon: number | null;
  active: boolean;
  last_seen: string;
}

interface TrafficSample {
  ts: string;
  rx: number;
  tx: number;
}

interface MapCluster {
  key: string;
  title: string;
  lat: number;
  lon: number;
  isLocal: boolean;
  providers: string[];
  sampleIps: string[];
  total: number;
  active: number;
  inactive: number;
  blocked: number;
}

const LOCAL_LAT = -6.2;
const LOCAL_LON = 106.8;

function formatTraffic(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function endpointKey(c: NetworkConnection): string {
  return `${c.process_name}|${c.protocol}|${c.remote_address}:${c.remote_port}|${c.local_port}`;
}

function parseRegionName(label: string): { region: string; provider: string | null } {
  const paren = label.match(/^(.+?)\s*\(([^)]+)\)$/);
  if (paren) {
    return { region: paren[1].trim(), provider: paren[2].trim() };
  }
  const slash = label.match(/^(.+?)\s*\/\s*(.+)$/);
  if (slash) {
    return { region: slash[1].trim(), provider: slash[2].trim() };
  }
  return { region: label, provider: null };
}

function clusterLabelOffset(cl: MapCluster): { dx: number; dy: number; anchor: "start" | "middle" | "end" } {
  if (cl.isLocal) return { dx: 12, dy: 14, anchor: "start" };
  if (cl.title.startsWith("Singapore")) return { dx: -12, dy: -12, anchor: "end" };
  if (cl.title.startsWith("Hong Kong")) return { dx: 12, dy: -8, anchor: "start" };
  return { dx: 0, dy: 17, anchor: "middle" };
}

export function Network({ active = true, onRequestRemediation, onToast }: NetworkProps) {
  const [viewMode, setViewMode] = useState<"monitor" | "tools">("monitor");
  const [trackedMap, setTrackedMap] = useState<Map<string, TrackedEndpoint>>(new Map());
  const [managedRules, setManagedRules] = useState<ManagedFirewallRule[]>([]);
  const [trafficSamples, setTrafficSamples] = useState<TrafficSample[]>([]);
  const [sessionRx, setSessionRx] = useState(0);
  const [sessionTx, setSessionTx] = useState(0);

  const [query, setQuery] = useState("");
  const [scope, setScope] = useState<ConnectionScope>("all");
  const [proto, setProto] = useState<string>("all");
  const [rightTab, setRightTab] = useState<"map" | "log">("map");
  const [livePolling, setLivePolling] = useState(true);
  const [selectedApp, setSelectedApp] = useState<string | null>(null);
  const [selectedClusterKey, setSelectedClusterKey] = useState<string | null>(null);
  const [hoveredCluster, setHoveredCluster] = useState<MapCluster | null>(null);
  const [expandedApps, setExpandedApps] = useState<Set<string>>(new Set());

  const [zoom, setZoom] = useState(1.15);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const dragState = useRef<{ active: boolean; startX: number; startY: number; origX: number; origY: number }>({
    active: false,
    startX: 0,
    startY: 0,
    origX: 0,
    origY: 0,
  });

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const isFirstPoll = useRef(true);
  const mountedRef = useRef(true);
  const inFlightRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const countryPaths = useMemo(() => getWorldCountryPaths(), []);
  const renderedCountryPaths = useMemo(
    () => (
      <g fill="#262626" stroke="#393939" strokeWidth="0.5">
        {countryPaths.map((d, idx) => (
          <path key={idx} d={d} />
        ))}
      </g>
    ),
    [countryPaths],
  );

  const refresh = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    try {
      const [snap, rules] = await Promise.all([
        getNetworkMonitorSnapshot(),
        listManagedFirewallRules(),
      ]);
      if (!mountedRef.current) return;
      setManagedRules(rules);

      setTrackedMap((prev) => {
        const next = new Map<string, TrackedEndpoint>();
        for (const [k, v] of prev.entries()) {
          next.set(k, { ...v, active: false });
        }
        for (const c of snap.connections) {
          const k = endpointKey(c);
          next.set(k, {
            key: k,
            protocol: c.protocol,
            local_address: c.local_address,
            local_port: c.local_port,
            remote_address: c.remote_address,
            remote_port: c.remote_port,
            state: c.state,
            pid: c.pid,
            process_name: c.process_name,
            exe_path: c.exe_path,
            is_local: c.is_local,
            region_label: c.region_label,
            lat: c.lat,
            lon: c.lon,
            active: true,
            last_seen: snap.timestamp,
          });
        }
        // Cap in-session history so memory stays bounded during long runs.
        if (next.size > 1000) {
          const trimmed = Array.from(next.entries()).slice(-1000);
          return new Map(trimmed);
        }
        return next;
      });

      if (isFirstPoll.current) {
        isFirstPoll.current = false;
      } else {
        setSessionRx((v) => v + snap.received_delta_bytes);
        setSessionTx((v) => v + snap.transmitted_delta_bytes);
        setTrafficSamples((prev) => [
          ...prev.slice(-29),
          {
            ts: snap.timestamp,
            rx: snap.received_delta_bytes,
            tx: snap.transmitted_delta_bytes,
          },
        ]);
      }

      setError(null);
    } catch (err) {
      if (mountedRef.current) {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      inFlightRef.current = false;
      if (mountedRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  useEffect(() => {
    if (!active || !livePolling) return;
    const id = window.setInterval(() => {
      if (!document.hidden) refresh();
    }, 3000);
    const onVis = () => {
      if (!document.hidden) refresh();
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [active, livePolling, refresh]);

  const blockedRulesByApp = useMemo(() => {
    const map = new Map<string, ManagedFirewallRule>();
    for (const r of managedRules) {
      if (r.status === "applied") {
        map.set(r.app_path.toLowerCase(), r);
      }
    }
    return map;
  }, [managedRules]);

  const isEndpointBlocked = useCallback(
    (e: TrackedEndpoint) => {
      if (!e.exe_path) return false;
      return blockedRulesByApp.has(e.exe_path.toLowerCase());
    },
    [blockedRulesByApp],
  );

  const filteredEndpoints = useMemo(() => {
    const q = query.trim().toLowerCase();
    return Array.from(trackedMap.values()).filter((e) => {
      if (proto !== "all" && e.protocol !== proto) return false;
      if (scope === "active" && !e.active) return false;
      if (scope === "external" && e.is_local) return false;
      if (scope === "local" && !e.is_local) return false;
      if (scope === "blocked" && !isEndpointBlocked(e)) return false;
      if (!q) return true;
      return (
        e.process_name.toLowerCase().includes(q) ||
        e.remote_address.toLowerCase().includes(q) ||
        e.region_label.toLowerCase().includes(q) ||
        String(e.remote_port).includes(q) ||
        String(e.local_port).includes(q)
      );
    });
  }, [trackedMap, proto, scope, query, isEndpointBlocked]);

  const mapEndpoints = useMemo(() => {
    if (!selectedApp) return filteredEndpoints;
    return filteredEndpoints.filter((e) => e.process_name === selectedApp);
  }, [filteredEndpoints, selectedApp]);

  const mapClusters = useMemo(() => {
    const clusters: MapCluster[] = [];
    let unknownCount = 0;

    for (const e of mapEndpoints) {
      if (e.lat === null || e.lon === null) {
        unknownCount += 1;
        continue;
      }
      const blocked = isEndpointBlocked(e);
      const { region, provider } = parseRegionName(e.region_label);

      // Merge nearby coordinates (~6 deg) while keeping local host separate from remote endpoints.
      const existing = clusters.find(
        (c) =>
          c.isLocal === e.is_local &&
          Math.abs(c.lat - e.lat!) < 6 &&
          Math.abs(c.lon - e.lon!) < 6,
      );

      if (existing) {
        existing.total += 1;
        if (e.active) existing.active += 1;
        else existing.inactive += 1;
        if (blocked) existing.blocked += 1;
        if (provider && !existing.providers.includes(provider)) {
          existing.providers.push(provider);
        }
        if (e.remote_address !== "*" && existing.sampleIps.length < 4 && !existing.sampleIps.includes(e.remote_address)) {
          existing.sampleIps.push(e.remote_address);
        }
      } else {
        clusters.push({
          key: e.is_local ? "local-host" : `${region}-${e.lat.toFixed(1)}-${e.lon.toFixed(1)}`,
          title: e.is_local ? "Indonesia (Local)" : region,
          lat: e.lat,
          lon: e.lon,
          isLocal: e.is_local,
          providers: provider ? [provider] : [],
          sampleIps: e.remote_address !== "*" ? [e.remote_address] : [],
          total: 1,
          active: e.active ? 1 : 0,
          inactive: e.active ? 0 : 1,
          blocked: blocked ? 1 : 0,
        });
      }
    }

    return { items: clusters, unknownCount };
  }, [mapEndpoints, isEndpointBlocked]);

  const activeCluster = useMemo(
    () => mapClusters.items.find((c) => c.key === selectedClusterKey) ?? null,
    [mapClusters.items, selectedClusterKey],
  );

  const leftEndpoints = useMemo(() => {
    if (!activeCluster) return filteredEndpoints;
    return filteredEndpoints.filter((e) => {
      if (e.lat === null || e.lon === null) return false;
      return (
        e.is_local === activeCluster.isLocal &&
        Math.abs(e.lat - activeCluster.lat) < 6 &&
        Math.abs(e.lon - activeCluster.lon) < 6
      );
    });
  }, [filteredEndpoints, activeCluster]);

  const appGroups = useMemo(() => {
    const groups = new Map<
      string,
      {
        name: string;
        exePath: string | null;
        items: TrackedEndpoint[];
        activeCount: number;
        blockedRule: ManagedFirewallRule | null;
      }
    >();
    for (const e of leftEndpoints) {
      const existing = groups.get(e.process_name);
      const rule = e.exe_path ? blockedRulesByApp.get(e.exe_path.toLowerCase()) ?? null : null;
      if (existing) {
        existing.items.push(e);
        if (e.active) existing.activeCount += 1;
        if (!existing.exePath && e.exe_path) existing.exePath = e.exe_path;
        if (!existing.blockedRule && rule) existing.blockedRule = rule;
      } else {
        groups.set(e.process_name, {
          name: e.process_name,
          exePath: e.exe_path,
          items: [e],
          activeCount: e.active ? 1 : 0,
          blockedRule: rule,
        });
      }
    }
    return Array.from(groups.values()).sort(
      (a, b) => b.activeCount - a.activeCount || b.items.length - a.items.length,
    );
  }, [leftEndpoints, blockedRulesByApp]);

  const toggleExpand = (name: string) => {
    setExpandedApps((prev) => {
      const next = new Set(prev);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });
  };

  const handleToggleBlock = (appName: string, exePath: string | null, existingRule: ManagedFirewallRule | null) => {
    if (!exePath) {
      onToast(`Executable path unavailable for ${appName}.`);
      return;
    }
    if (existingRule) {
      onRequestRemediation({
        title: `Allow Outbound Traffic for ${appName}`,
        targetResource: `${existingRule.rule_name} (${exePath})`,
        stateBefore: `Blocked by managed rule ${existingRule.rule_name}`,
        stateAfter: "Deletes BakwanSEC netsh block rule and restores outbound access.",
        sideEffects: "Application regains outbound network access.",
        requiredPrivilege: "Administrator (UAC elevated)",
        rollbackPlan: "Click Block again on this application row.",
        onApprove: async () => {
          await rollbackManagedFirewallRule(existingRule.id);
          onToast(`Allowed ${appName}.`);
          await refresh();
        },
      });
      return;
    }

    const sanitized = appName.replace(/[^a-zA-Z0-9_-]/g, "_");
    const ruleName = `BakwanSEC-Net-${sanitized}`;
    onRequestRemediation({
      title: `Block Outbound Traffic for ${appName}`,
      targetResource: `${ruleName} -> ${exePath}`,
      stateBefore: "Outbound traffic permitted by default Windows Firewall policy.",
      stateAfter: `Creates netsh advfirewall block rule '${ruleName}' (OUT).`,
      sideEffects: "Immediately blocks new outbound connections from this executable.",
      requiredPrivilege: "Administrator (UAC elevated)",
      rollbackPlan: "Click Allow on this app or rollback in Firewall page.",
      onApprove: async () => {
        await applyManagedFirewallRule(ruleName, exePath, "out");
        onToast(`Blocked ${appName}.`);
        await refresh();
      },
    });
  };

  if (loading && trackedMap.size === 0) {
    return (
      <div
        className="surface-card flex h-64 items-center justify-center p-6 text-xs"
        style={{ color: "var(--text-muted)" }}
      >
        Loading Network Monitor...
      </div>
    );
  }

  if (error && trackedMap.size === 0) {
    return (
      <div className="surface-card p-4 text-sm" style={{ color: "var(--status-critical-text)" }}>
        {error}
      </div>
    );
  }

  const [homeX, homeY] = projectEquirect(LOCAL_LAT, LOCAL_LON);
  const maxTraffic = Math.max(1024, ...trafficSamples.map((s) => s.rx + s.tx));

  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[600px] flex-col gap-3">
      <div className="flex shrink-0 items-center justify-between">
        <div className="segmented-track" role="tablist" aria-label="Network views">
          <button
            type="button"
            role="tab"
            aria-selected={viewMode === "monitor"}
            onClick={() => setViewMode("monitor")}
            className={`segmented-btn ${viewMode === "monitor" ? "segmented-btn-active" : ""}`}
          >
            Live Connections
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={viewMode === "tools"}
            onClick={() => setViewMode("tools")}
            className={`segmented-btn ${viewMode === "tools" ? "segmented-btn-active" : ""}`}
          >
            DNS & Network Tools
          </button>
        </div>
      </div>

      {viewMode === "tools" ? (
        <NetworkToolsPanel onRequestRemediation={onRequestRemediation} onToast={onToast} />
      ) : (
        <>
      <section className="surface-card flex shrink-0 flex-wrap items-center justify-between gap-2.5 p-3">
        <div className="flex flex-wrap items-center gap-2">
          {(
            [
              ["all", "All Connections"],
              ["active", "Active Only"],
              ["external", "External"],
              ["local", "Local Network"],
              ["blocked", "Blocked"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setScope(id)}
              className={`min-h-[36px] cursor-pointer rounded-lg px-3 text-xs font-medium ${
                scope === id ? "btn-primary" : "btn-secondary"
              }`}
            >
              {label}
            </button>
          ))}
          <select
            aria-label="Filter protocol"
            value={proto}
            onChange={(e) => setProto(e.target.value)}
            className="inset-box min-h-[36px] px-2.5 text-xs outline-none"
          >
            <option value="all">All Proto</option>
            <option value="TCP">TCP</option>
            <option value="TCP6">TCP6</option>
            <option value="UDP">UDP</option>
            <option value="UDP6">UDP6</option>
          </select>
        </div>

        <div className="flex flex-1 flex-wrap items-center justify-end gap-2">
          <input
            type="search"
            aria-label="Search apps, IPs, ports, or regions"
            placeholder="Search apps, IPs, ports, or regions..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="inset-box min-h-[36px] w-full max-w-xs px-3 text-xs outline-none"
          />
          <button
            type="button"
            onClick={() => setLivePolling((p) => !p)}
            className="btn-secondary flex min-h-[36px] cursor-pointer items-center gap-1.5 rounded-lg px-3 text-xs"
          >
            {livePolling ? (
              <Pause className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>{livePolling ? "Live 3s" : "Paused"}</span>
          </button>
          <button
            type="button"
            onClick={refresh}
            className="btn-secondary flex min-h-[36px] cursor-pointer items-center gap-1.5 rounded-lg px-3 text-xs"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span className="font-mono">
              {appGroups.length} apps, {leftEndpoints.length} endpoints
            </span>
          </button>
        </div>
      </section>

      <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 lg:grid-cols-12">
        <section className="surface-card flex h-full min-h-0 flex-col overflow-hidden lg:col-span-5">
          <div
            className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-xs font-semibold"
            style={{ borderBottom: "1px solid var(--border-subtle)" }}
          >
            <span>Applications ({appGroups.length})</span>
            <div className="flex items-center gap-2">
              {activeCluster && (
                <button
                  type="button"
                  onClick={() => setSelectedClusterKey(null)}
                  className="cursor-pointer rounded px-2 py-0.5 text-xs"
                  style={{
                    background: "var(--bg-inset)",
                    color: "var(--accent-text)",
                    border: "1px solid var(--border-subtle)",
                  }}
                >
                  Region: {activeCluster.title} (Clear)
                </button>
              )}
              {selectedApp && (
                <button
                  type="button"
                  onClick={() => setSelectedApp(null)}
                  className="cursor-pointer text-xs hover:underline"
                  style={{ color: "var(--accent-text)" }}
                >
                  Show all on map
                </button>
              )}
            </div>
          </div>
          <div className="flex-1 divide-y overflow-y-auto" style={{ borderColor: "var(--border-subtle)" }}>
            {appGroups.map((grp) => {
              const expanded = expandedApps.has(grp.name);
              const isSelected = selectedApp === grp.name;
              const isBlocked = grp.blockedRule !== null;
              const dots = Math.min(8, Math.max(1, grp.items.length));

              return (
                <div key={grp.name}>
                  <div
                    className="flex items-center justify-between gap-2 px-3 py-2 text-xs transition-colors"
                    style={{
                      background: isSelected ? "var(--bg-inset)" : "transparent",
                    }}
                  >
                    <button
                      type="button"
                      onClick={() => {
                        toggleExpand(grp.name);
                        setSelectedApp(isSelected ? null : grp.name);
                      }}
                      className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 text-left"
                    >
                      {expanded ? (
                        <ChevronDown className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      ) : (
                        <ChevronRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      )}
                      <span className="truncate font-medium">{grp.name}</span>
                      <span className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                        ({grp.items.length})
                      </span>
                    </button>

                    <div className="flex shrink-0 items-center gap-2">
                      <div className="hidden items-center gap-0.5 sm:flex" aria-hidden="true">
                        {Array.from({ length: 8 }).map((_, i) => (
                          <span
                            key={i}
                            className="h-2 w-1.5 rounded-[2px]"
                            style={{
                              background:
                                i < dots
                                  ? isBlocked
                                    ? "#ef4444"
                                    : grp.activeCount > 0
                                      ? "#22c55e"
                                      : "#3b82f6"
                                  : "var(--bg-inset)",
                            }}
                          />
                        ))}
                      </div>

                      <button
                        type="button"
                        title={isBlocked ? `Allow ${grp.name}` : `Block ${grp.name}`}
                        onClick={() => handleToggleBlock(grp.name, grp.exePath, grp.blockedRule)}
                        className="flex h-7 cursor-pointer items-center gap-1 rounded-md px-2 text-xs font-semibold"
                        style={{
                          background: isBlocked
                            ? "rgba(239, 68, 68, 0.18)"
                            : "rgba(34, 197, 94, 0.16)",
                          color: isBlocked ? "#fca5a5" : "#86efac",
                          border: isBlocked
                            ? "1px solid rgba(239, 68, 68, 0.45)"
                            : "1px solid rgba(34, 197, 94, 0.45)",
                        }}
                      >
                        {isBlocked ? (
                          <>
                            <X className="h-3 w-3" aria-hidden="true" />
                            <span>Blocked</span>
                          </>
                        ) : (
                          <>
                            <Check className="h-3 w-3" aria-hidden="true" />
                            <span>Allow</span>
                          </>
                        )}
                      </button>
                    </div>
                  </div>

                  {expanded && (
                    <div
                      className="space-y-1 px-7 py-2 text-xs"
                      style={{ background: "var(--bg-inset)" }}
                    >
                      {grp.items.slice(0, 40).map((item) => (
                        <div
                          key={item.key}
                          className="flex items-center justify-between gap-2 font-mono"
                        >
                          <div className="flex min-w-0 items-center gap-1.5">
                            <span
                              className="h-2 w-2 shrink-0 rounded-full"
                              style={{
                                background: isEndpointBlocked(item)
                                  ? "#ef4444"
                                  : item.active
                                    ? "#22c55e"
                                    : "#3b82f6",
                              }}
                            />
                            <span className="truncate">
                              {item.remote_address}:{item.remote_port}
                            </span>
                          </div>
                          <span className="shrink-0" style={{ color: "var(--text-muted)" }}>
                            {item.protocol} | {item.region_label}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>

        <section className="surface-card flex h-full min-h-0 flex-col overflow-hidden lg:col-span-7">
          <div
            className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
            style={{ borderBottom: "1px solid var(--border-subtle)" }}
          >
            <div className="flex gap-1.5">
              <button
                type="button"
                onClick={() => setRightTab("map")}
                className={`flex min-h-[32px] cursor-pointer items-center gap-1.5 rounded-md px-3 text-xs font-medium ${
                  rightTab === "map" ? "btn-primary" : "btn-secondary"
                }`}
              >
                <Globe className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Map</span>
              </button>
              <button
                type="button"
                onClick={() => setRightTab("log")}
                className={`flex min-h-[32px] cursor-pointer items-center gap-1.5 rounded-md px-3 text-xs font-medium ${
                  rightTab === "log" ? "btn-primary" : "btn-secondary"
                }`}
              >
                <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Log ({leftEndpoints.length})</span>
              </button>
            </div>

            <div className="flex items-center gap-3 text-xs" style={{ color: "var(--text-muted)" }}>
              <span className="flex items-center gap-1">
                <span className="h-2 w-2 rounded-full" style={{ background: "#22c55e" }} />
                Active now
              </span>
              <span className="flex items-center gap-1">
                <span className="h-2 w-2 rounded-full" style={{ background: "#3b82f6" }} />
                Not active
              </span>
              <span className="flex items-center gap-1">
                <span className="h-2 w-2 rounded-full" style={{ background: "#ef4444" }} />
                Blocked
              </span>
            </div>
          </div>

          {rightTab === "map" ? (
            <div
              className="relative flex-1 cursor-grab overflow-hidden active:cursor-grabbing"
              style={{ background: "#161616" }}
              onMouseDown={(e) => {
                dragState.current = {
                  active: true,
                  startX: e.clientX,
                  startY: e.clientY,
                  origX: pan.x,
                  origY: pan.y,
                };
              }}
              onMouseMove={(e) => {
                if (!dragState.current.active) return;
                setPan({
                  x: dragState.current.origX + (e.clientX - dragState.current.startX),
                  y: dragState.current.origY + (e.clientY - dragState.current.startY),
                });
              }}
              onMouseUp={() => {
                dragState.current.active = false;
              }}
              onMouseLeave={() => {
                dragState.current.active = false;
              }}
            >
              <svg
                viewBox={`0 0 ${MAP_W} ${MAP_H}`}
                className="h-full w-full select-none"
                style={{
                  transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
                  transformOrigin: "50% 50%",
                  transition: dragState.current.active ? "none" : "transform 0.15s ease-out",
                }}
              >
                <defs>
                  <radialGradient id="oceanGrad" cx="55%" cy="50%" r="65%">
                    <stop offset="0%" stopColor="#1e1e1e" />
                    <stop offset="100%" stopColor="#161616" />
                  </radialGradient>
                </defs>
                <rect width={MAP_W} height={MAP_H} fill="url(#oceanGrad)" />

                <g stroke="#262626" strokeWidth="0.45" strokeDasharray="2 3">
                  <line x1="0" y1={MAP_H / 2} x2={MAP_W} y2={MAP_H / 2} />
                  <line x1="0" y1={(66.5 / 180) * MAP_H} x2={MAP_W} y2={(66.5 / 180) * MAP_H} />
                  <line x1="0" y1={(113.5 / 180) * MAP_H} x2={MAP_W} y2={(113.5 / 180) * MAP_H} />
                  <line x1={MAP_W / 2} y1="0" x2={MAP_W / 2} y2={MAP_H} />
                </g>

                {renderedCountryPaths}

                {mapClusters.items
                  .filter((cl) => !cl.isLocal)
                  .map((cl) => {
                    const [tx, ty] = projectEquirect(cl.lat, cl.lon);
                    const mx = (homeX + tx) / 2;
                    const my = Math.min(homeY, ty) - 28;
                    const stroke =
                      cl.blocked > 0 ? "#fa4d56" : cl.active > 0 ? "#42be65" : "#4589ff";
                    const dimmed = selectedClusterKey && selectedClusterKey !== cl.key;
                    return (
                      <path
                        key={`arc-${cl.key}`}
                        d={`M ${homeX} ${homeY} Q ${mx} ${my} ${tx} ${ty}`}
                        fill="none"
                        stroke={stroke}
                        strokeWidth={cl.active > 0 ? 1.4 : 0.9}
                        strokeDasharray={cl.active === 0 ? "3 3" : undefined}
                        strokeOpacity={dimmed ? 0.18 : cl.active > 0 ? 0.88 : 0.55}
                      />
                    );
                  })}

                {mapClusters.items.map((cl) => {
                  const [tx, ty] = projectEquirect(cl.lat, cl.lon);
                  const fill = cl.isLocal
                    ? "#08bdba"
                    : cl.blocked > 0
                      ? "#fa4d56"
                      : cl.active > 0
                        ? "#42be65"
                        : "#4589ff";
                  const radius = cl.isLocal ? 7.5 : Math.min(13, 8 + Math.log2(cl.total + 1) * 1.4);
                  const extra = cl.providers.length > 1 ? ` +${cl.providers.length - 1}` : "";
                  const pillText = `${cl.title}${extra}`;
                  const pillW = Math.max(46, pillText.length * 4.7 + 12);
                  const offset = clusterLabelOffset(cl);
                  const pillX =
                    offset.anchor === "end"
                      ? tx + offset.dx - pillW
                      : offset.anchor === "start"
                        ? tx + offset.dx
                        : tx - pillW / 2;
                  const pillY = ty + offset.dy - 9;
                  const isChosen = selectedClusterKey === cl.key;

                  return (
                    <g
                      key={cl.key}
                      className="cursor-pointer"
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedClusterKey((prev) => (prev === cl.key ? null : cl.key));
                      }}
                      onMouseEnter={() => setHoveredCluster(cl)}
                      onMouseLeave={() => setHoveredCluster(null)}
                    >
                      <circle
                        cx={tx}
                        cy={ty}
                        r={radius + 3}
                        fill={fill}
                        fillOpacity={isChosen ? 0.35 : 0.16}
                      />
                      <circle
                        cx={tx}
                        cy={ty}
                        r={radius}
                        fill={fill}
                        stroke={isChosen ? "#ffffff" : "#07101f"}
                        strokeWidth={isChosen ? 1.5 : 1}
                      />
                      <text
                        x={tx}
                        y={ty + 3}
                        textAnchor="middle"
                        fill="#ffffff"
                        fontSize="8"
                        fontWeight="700"
                        fontFamily="Consolas, monospace"
                      >
                        {cl.total}
                      </text>

                      <rect
                        x={pillX}
                        y={pillY}
                        width={pillW}
                        height={13}
                        rx={3.5}
                        fill="rgba(6, 16, 30, 0.9)"
                        stroke={isChosen ? fill : "#1f3a5f"}
                        strokeWidth={0.7}
                      />
                      <text
                        x={pillX + pillW / 2}
                        y={pillY + 9.2}
                        textAnchor="middle"
                        fill="#e2e8f0"
                        fontSize="7"
                        fontWeight="600"
                      >
                        {pillText}
                      </text>
                    </g>
                  );
                })}
              </svg>

              {hoveredCluster && (
                <div
                  className="pointer-events-none absolute left-3 top-3 max-w-xs space-y-1 rounded-lg p-2.5 text-xs shadow-xl"
                  style={{
                    background: "rgba(6, 16, 30, 0.94)",
                    border: "1px solid var(--border-strong)",
                    color: "#e2e8f0",
                  }}
                >
                  <div className="font-semibold text-white">{hoveredCluster.title}</div>
                  {hoveredCluster.providers.length > 0 && (
                    <div className="text-xs" style={{ color: "#93c5fd" }}>
                      Providers: {hoveredCluster.providers.join(", ")}
                    </div>
                  )}
                  <div className="flex gap-2 font-mono text-xs">
                    <span style={{ color: "#4ade80" }}>Active: {hoveredCluster.active}</span>
                    <span style={{ color: "#60a5fa" }}>Inactive: {hoveredCluster.inactive}</span>
                    {hoveredCluster.blocked > 0 && (
                      <span style={{ color: "#f87171" }}>Blocked: {hoveredCluster.blocked}</span>
                    )}
                  </div>
                  {hoveredCluster.sampleIps.length > 0 && (
                    <div className="font-mono text-xs" style={{ color: "#94a3b8" }}>
                      {hoveredCluster.sampleIps.join(", ")}
                    </div>
                  )}
                </div>
              )}

              <div
                className="absolute bottom-3 left-3 flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs"
                style={{
                  background: "rgba(6, 16, 30, 0.9)",
                  border: "1px solid var(--border-subtle)",
                  color: "#cbd5e1",
                }}
              >
                <ShieldBan className="h-3.5 w-3.5" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
                <span>{mapClusters.unknownCount} without a known location</span>
                <span style={{ color: "var(--accent-text)" }}>Offline CIDR Map</span>
              </div>

              <div className="absolute bottom-3 right-3 flex flex-col gap-1">
                <button
                  type="button"
                  aria-label="Zoom in map"
                  onClick={() => setZoom((z) => Math.min(3, Number((z + 0.3).toFixed(2))))}
                  className="btn-secondary flex h-8 w-8 cursor-pointer items-center justify-center rounded-md"
                >
                  <ZoomIn className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Zoom out map"
                  onClick={() => setZoom((z) => Math.max(1, Number((z - 0.3).toFixed(2))))}
                  className="btn-secondary flex h-8 w-8 cursor-pointer items-center justify-center rounded-md"
                >
                  <ZoomOut className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-label="Reset map view"
                  onClick={() => {
                    setZoom(1.15);
                    setPan({ x: 0, y: 0 });
                  }}
                  className="btn-secondary flex h-8 w-8 cursor-pointer items-center justify-center rounded-md"
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          ) : (
            <div className="table-shell flex-1 overflow-y-auto border-0">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2">App</th>
                    <th className="px-3 py-2">Proto</th>
                    <th className="px-3 py-2">Remote</th>
                    <th className="px-3 py-2">Region</th>
                  </tr>
                </thead>
                <tbody>
                  {leftEndpoints.slice(0, 200).map((item) => {
                    const blocked = isEndpointBlocked(item);
                    return (
                      <tr key={item.key}>
                        <td className="px-3 py-1.5">
                          <span
                            className="inline-block h-2 w-2 rounded-full"
                            style={{
                              background: blocked ? "#ef4444" : item.active ? "#22c55e" : "#3b82f6",
                            }}
                          />
                        </td>
                        <td className="px-3 py-1.5 font-medium">{item.process_name}</td>
                        <td className="px-3 py-1.5 font-mono" style={{ color: "var(--accent-text)" }}>
                          {item.protocol}
                        </td>
                        <td className="px-3 py-1.5 font-mono">
                          {item.remote_address}:{item.remote_port}
                        </td>
                        <td className="px-3 py-1.5" style={{ color: "var(--text-muted)" }}>
                          {item.region_label}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      <section className="surface-card flex flex-wrap items-center justify-between gap-4 px-4 py-3">
        <div className="flex items-center gap-3 text-xs">
          <span className="font-semibold">Live Traffic Timeline</span>
          <span className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>
            {trafficSamples.length} samples (3s interval)
          </span>
        </div>

        <div className="flex h-10 flex-1 items-end gap-1 px-2" aria-label="Network traffic timeline">
          {trafficSamples.length === 0 ? (
            <span className="text-xs" style={{ color: "var(--text-muted)" }}>
              Waiting for next 3s sample...
            </span>
          ) : (
            trafficSamples.map((s) => {
              const rxPct = Math.max(6, Math.round((s.rx / maxTraffic) * 100));
              const txPct = Math.max(4, Math.round((s.tx / maxTraffic) * 100));
              return (
                <div
                  key={s.ts}
                  title={`Rx ${formatTraffic(s.rx)} | Tx ${formatTraffic(s.tx)}`}
                  className="flex h-full flex-1 flex-col justify-end gap-0.5"
                >
                  <div className="w-full rounded-t-[2px]" style={{ height: `${rxPct}%`, background: "#3b82f6" }} />
                  <div className="w-full rounded-b-[2px]" style={{ height: `${txPct}%`, background: "#22c55e" }} />
                </div>
              );
            })
          )}
        </div>

        <div className="flex items-center gap-4 font-mono text-xs">
          <span style={{ color: "#60a5fa" }}>Received {formatTraffic(sessionRx)}</span>
          <span style={{ color: "#4ade80" }}>Sent {formatTraffic(sessionTx)}</span>
        </div>
      </section>
        </>
      )}
    </div>
  );
}
