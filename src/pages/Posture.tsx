import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  HelpCircle,
  RefreshCw,
  Search,
  Shield,
} from "lucide-react";
import type { FindingDetail } from "../components/DetailDrawer";
import { StatusBadge } from "../components/StatusBadge";
import { subscribeCacheClear } from "../lib/cache";
import {
  listSecurityChecks,
  openSecurityUri,
  openWindowsSecurity,
  runDefenderQuickScan,
  scanSecurityPosture,
  updateDefenderSignatures,
} from "../lib/tauri";

const CHECK_URI_KEY: Record<string, string> = {
  defender_rtp: "threatsettings",
  defender_service: "threatsettings",
  windows_firewall: "network",
  windows_update_service: "windowsupdate",
  smartscreen: "smartscreen",
  uac_enabled: "uac",
  tamper_protection: "threatsettings",
  controlled_folder_access: "ransomware",
  bitlocker: "bitlocker",
};
import type { CheckStatus, SecurityCheck } from "../types/security";

interface PostureProps {
  onOpenFinding: (finding: FindingDetail) => void;
  onToast?: (msg: string) => void;
}

function StatusGlyph({ status, size = "sm" }: { status: CheckStatus; size?: "sm" | "lg" }) {
  const cls = size === "lg" ? "h-8 w-8 shrink-0" : "h-4 w-4 shrink-0";
  switch (status) {
    case "secure":
      return <CheckCircle2 className={cls} style={{ color: "var(--status-secure-text)" }} aria-hidden="true" />;
    case "warning":
      return <AlertTriangle className={cls} style={{ color: "var(--status-warning-text)" }} aria-hidden="true" />;
    case "critical":
      return <AlertCircle className={cls} style={{ color: "var(--status-critical-text)" }} aria-hidden="true" />;
    default:
      return <HelpCircle className={cls} style={{ color: "var(--status-unknown-text)" }} aria-hidden="true" />;
  }
}

export function Posture({ onOpenFinding, onToast }: PostureProps) {
  const [checks, setChecks] = useState<SecurityCheck[]>([]);
  const [mode, setMode] = useState<"attention" | "all">("all");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [showRec, setShowRec] = useState(true);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [actionBusy, setActionBusy] = useState<"scan" | "sig" | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const data = await listSecurityChecks();
      const next = data.length === 0 ? await scanSecurityPosture() : data;
      setChecks(next);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    load(false);
    return subscribeCacheClear(() => load(true));
  }, [load]);

  const handleRescan = async () => {
    setScanning(true);
    try {
      setChecks(await scanSecurityPosture());
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
    }
  };

  const attentionCount = useMemo(
    () => checks.filter((c) => c.status === "critical" || c.status === "warning" || c.status === "unknown").length,
    [checks],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return checks.filter((c) => {
      if (mode === "attention" && c.status === "secure") return false;
      if (!q) return true;
      return (
        c.title.toLowerCase().includes(q) ||
        c.category.toLowerCase().includes(q) ||
        c.observed_value.toLowerCase().includes(q)
      );
    });
  }, [checks, mode, query]);

  const grouped = useMemo(() => {
    const map = new Map<string, SecurityCheck[]>();
    for (const c of filtered) {
      const list = map.get(c.category) ?? [];
      list.push(c);
      map.set(c.category, list);
    }
    return Array.from(map.entries());
  }, [filtered]);

  useEffect(() => {
    if (filtered.length === 0) {
      setSelectedId(null);
      return;
    }
    if (!selectedId || !filtered.some((c) => c.check_id === selectedId)) {
      setSelectedId(filtered[0].check_id);
    }
  }, [filtered, selectedId]);

  const selected = useMemo(
    () => filtered.find((c) => c.check_id === selectedId) ?? null,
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

  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-4">
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3">
        <div className="segmented-track" role="tablist" aria-label="Check filter">
          <button
            type="button"
            role="tab"
            aria-selected={mode === "attention"}
            onClick={() => setMode("attention")}
            className={`segmented-btn ${mode === "attention" ? "segmented-btn-active" : ""}`}
          >
            Needs Attention ({attentionCount})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "all"}
            onClick={() => setMode("all")}
            className={`segmented-btn ${mode === "all" ? "segmented-btn-active" : ""}`}
          >
            All ({checks.length})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
              style={{ color: "var(--text-muted)" }}
              aria-hidden="true"
            />
            <input
              type="text"
              aria-label="Search checks"
              placeholder="Search checks..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="pill-input w-56 pl-8 pr-3 text-xs focus:outline-none"
            />
          </div>

          <button
            type="button"
            disabled={actionBusy !== null}
            onClick={async () => {
              setActionBusy("scan");
              try {
                onToast?.(await runDefenderQuickScan());
              } catch (err) {
                onToast?.(err instanceof Error ? err.message : String(err));
              } finally {
                setActionBusy(null);
              }
            }}
            className="btn-secondary inline-flex h-[30px] cursor-pointer items-center gap-1.5 rounded-full px-3 text-xs font-medium disabled:opacity-50"
          >
            <Shield className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{actionBusy === "scan" ? "Scanning..." : "Quick Scan"}</span>
          </button>

          <button
            type="button"
            disabled={actionBusy !== null}
            onClick={async () => {
              setActionBusy("sig");
              try {
                onToast?.(await updateDefenderSignatures());
              } catch (err) {
                onToast?.(err instanceof Error ? err.message : String(err));
              } finally {
                setActionBusy(null);
              }
            }}
            className="btn-secondary inline-flex h-[30px] cursor-pointer items-center gap-1.5 rounded-full px-3 text-xs font-medium disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${actionBusy === "sig" ? "animate-spin" : ""}`} aria-hidden="true" />
            <span>{actionBusy === "sig" ? "Updating..." : "Update Signatures"}</span>
          </button>

          <button
            type="button"
            onClick={() => openWindowsSecurity().catch((err) => onToast?.(String(err)))}
            className="btn-secondary inline-flex h-[30px] cursor-pointer items-center gap-1.5 rounded-full px-3 text-xs font-medium"
          >
            <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Windows Security</span>
          </button>

          <button
            type="button"
            disabled={scanning}
            onClick={handleRescan}
            className="btn-secondary inline-flex h-[30px] cursor-pointer items-center gap-1.5 rounded-full px-3 text-xs font-medium disabled:cursor-not-allowed disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${scanning ? "animate-spin" : ""}`} aria-hidden="true" />
            <span>{scanning ? "Checking..." : "Re-check"}</span>
          </button>
        </div>
      </div>

      <div className="master-detail grid min-h-0 flex-1 grid-cols-1 lg:grid-cols-12">
        <div
          className="lg:col-span-5 min-h-0 overflow-y-auto border-b lg:border-b-0 lg:border-r"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          {grouped.length === 0 ? (
            <div className="p-6 text-center text-xs" style={{ color: "var(--text-muted)" }}>
              No checks match this filter.
            </div>
          ) : (
            <div className="py-2">
              {grouped.map(([category, items]) => (
                <div key={category} className="mb-2 last:mb-0">
                  <div
                    className="px-4 py-1.5 text-xs font-semibold"
                    style={{ color: "var(--text-muted)" }}
                  >
                    {category}
                  </div>
                  <div className="space-y-0.5 px-2">
                    {items.map((c) => {
                      const active = c.check_id === selected?.check_id;
                      return (
                        <button
                          key={c.check_id}
                          type="button"
                          onClick={() => setSelectedId(c.check_id)}
                          className="flex w-full cursor-pointer items-center gap-2.5 rounded-[8px] px-2.5 py-2 text-left transition-colors"
                          style={{
                            background: active ? "var(--bg-row-selected)" : "transparent",
                          }}
                        >
                          <StatusGlyph status={c.status} size="sm" />
                          <span
                            className="min-w-0 flex-1 truncate text-[13px] font-medium"
                            style={{ color: "var(--text-primary)" }}
                          >
                            {c.title}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-7 min-h-0 overflow-y-auto p-6">
          {!selected ? (
            <div className="flex h-full items-center justify-center text-xs" style={{ color: "var(--text-muted)" }}>
              Select a security check from the list to inspect evidence and remediation guidance.
            </div>
          ) : (
            <div className="space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex items-start gap-3.5">
                  <StatusGlyph status={selected.status} size="lg" />
                  <div>
                    <h2 className="text-[18px] font-bold leading-snug">{selected.title}</h2>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-xs">
                      <StatusBadge status={selected.status} />
                      <span style={{ color: "var(--text-muted)" }}>{selected.category}</span>
                    </div>
                  </div>
                </div>
              </div>

              <p className="text-[13px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                {selected.explanation}
              </p>

              <div className="inset-box space-y-2.5 p-4 text-xs">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <span style={{ color: "var(--text-muted)" }}>Observed</span>
                  <span className="font-mono font-medium" style={{ color: "var(--text-primary)" }}>
                    {selected.observed_value}
                  </span>
                </div>
                <div
                  className="flex flex-wrap items-baseline justify-between gap-2 pt-2.5"
                  style={{ borderTop: "1px solid var(--border-subtle)" }}
                >
                  <span style={{ color: "var(--text-muted)" }}>Expected</span>
                  <span className="font-mono font-medium" style={{ color: "var(--status-secure-text)" }}>
                    {selected.expected_value}
                  </span>
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="text-[13px] font-semibold">Why It Matters</div>
                <p className="text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                  {selected.risk}
                </p>
              </div>

              <div
                className="rounded-[8px] border p-3.5"
                style={{ borderColor: "var(--border-subtle)", background: "var(--bg-inset)" }}
              >
                <button
                  type="button"
                  onClick={() => setShowRec((prev) => !prev)}
                  className="flex w-full cursor-pointer items-center justify-between text-left text-xs font-semibold"
                >
                  <span>What to check & Recommendation</span>
                  {showRec ? (
                    <ChevronDown className="h-4 w-4" style={{ color: "var(--text-muted)" }} aria-hidden="true" />
                  ) : (
                    <ChevronRight className="h-4 w-4" style={{ color: "var(--text-muted)" }} aria-hidden="true" />
                  )}
                </button>
                {showRec && (
                  <p className="mt-2.5 font-mono text-xs leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                    {selected.recommendation}
                  </p>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <button
                  type="button"
                  disabled={scanning}
                  onClick={handleRescan}
                  className="btn-primary h-[30px] cursor-pointer px-3.5 text-xs disabled:opacity-50"
                >
                  {scanning ? "Checking..." : "Check Again"}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    onOpenFinding({
                      title: selected.title,
                      status: selected.status,
                      category: selected.category,
                      whatFound: selected.explanation,
                      observedAt: selected.checked_at,
                      whyItMatters: selected.risk,
                      evidence: `Observed: ${selected.observed_value}\nExpected: ${selected.expected_value}`,
                      confidence: selected.status === "unknown" ? "low" : "high",
                      limitations:
                        selected.status === "unknown"
                          ? "Key unreadable without Administrator privileges or unsupported on this edition."
                          : "Direct Windows Registry state read.",
                      recommendation: selected.recommendation,
                    })
                  }
                  className="btn-secondary h-[30px] cursor-pointer px-3.5 text-xs font-medium"
                >
                  Full Evidence Drawer
                </button>
                {CHECK_URI_KEY[selected.check_id] && (
                  <button
                    type="button"
                    onClick={() =>
                      openSecurityUri(CHECK_URI_KEY[selected.check_id]).catch((err) =>
                        onToast?.(String(err)),
                      )
                    }
                    className="btn-secondary inline-flex h-[30px] cursor-pointer items-center gap-1.5 px-3.5 text-xs font-medium"
                  >
                    <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Open Windows Settings</span>
                  </button>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
