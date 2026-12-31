import { useCallback, useEffect, useState } from "react";
import { ExternalLink, Globe, RefreshCw, RotateCcw, Server, Wrench } from "lucide-react";
import type { RemediationPreview } from "../components/RemediationModal";
import { ToggleSwitch } from "./ToggleSwitch";
import {
  getNetworkToolsSnapshot,
  openNetworkSettings,
  resetAdapterDns,
  runNetworkAction,
  setAdapterDns,
  toggleNetworkTweak,
} from "../lib/tauri";
import type { NetworkToolsSnapshot } from "../types/maintenance";

interface NetworkToolsPanelProps {
  onRequestRemediation: (preview: RemediationPreview) => void;
  onToast: (msg: string) => void;
}

const DNS_PRESETS: { name: string; subtitle: string; ipv4: string[]; ipv6: string[] }[] = [
  { name: "Automatic", subtitle: "DHCP", ipv4: [], ipv6: [] },
  { name: "Cloudflare", subtitle: "1.1.1.1", ipv4: ["1.1.1.1", "1.0.0.1"], ipv6: ["2606:4700:4700::1111", "2606:4700:4700::1001"] },
  { name: "OpenDNS", subtitle: "208.67.222.222", ipv4: ["208.67.222.222", "208.67.220.220"], ipv6: ["2620:0:ccc::2", "2620:0:ccd::2"] },
  { name: "Quad9", subtitle: "9.9.9.9", ipv4: ["9.9.9.9", "149.112.112.112"], ipv6: ["2620:fe::fe", "2620:fe::9"] },
  { name: "Google", subtitle: "8.8.8.8", ipv4: ["8.8.8.8", "8.8.4.4"], ipv6: ["2001:4860:4860::8888", "2001:4860:4860::8844"] },
  { name: "AlternateDNS", subtitle: "76.76.19.19", ipv4: ["76.76.19.19", "76.223.122.150"], ipv6: ["2602:fcbc::ad", "2602:fcbc:2::ad"] },
  { name: "AdGuard", subtitle: "94.140.14.14", ipv4: ["94.140.14.14", "94.140.15.15"], ipv6: ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"] },
  { name: "CleanBrowsing", subtitle: "185.228.168.168", ipv4: ["185.228.168.168", "185.228.168.169"], ipv6: ["2a0d:2a00:1::", "2a0d:2a00:2::"] },
  { name: "CleanBrowsing Adult", subtitle: "185.228.168.10", ipv4: ["185.228.168.10", "185.228.168.11"], ipv6: ["2a0d:2a00:1::1", "2a0d:2a00:2::1"] },
  { name: "Comodo Secure", subtitle: "8.26.56.26", ipv4: ["8.26.56.26", "8.20.247.20"], ipv6: ["2a00:d8a0:1:200::c056", "2a00:d8a0:1:200::c060"] },
  { name: "Verisign Public", subtitle: "64.6.64.6", ipv4: ["64.6.64.6", "64.6.65.6"], ipv6: ["2620:113::130", "2620:113::131"] },
];

export function NetworkToolsPanel({ onRequestRemediation, onToast }: NetworkToolsPanelProps) {
  const [snap, setSnap] = useState<NetworkToolsSnapshot | null>(null);
  const [selectedNic, setSelectedNic] = useState("");
  const [v4Primary, setV4Primary] = useState("");
  const [v4Secondary, setV4Secondary] = useState("");
  const [v6Primary, setV6Primary] = useState("");
  const [v6Secondary, setV6Secondary] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);

  const load = useCallback(() => {
    setLoading(true);
    getNetworkToolsSnapshot()
      .then((data) => {
        setSnap(data);
        if (data.adapters.length > 0 && !data.adapters.some((a) => a.name === selectedNic)) {
          setSelectedNic(data.adapters[0].name);
        }
      })
      .catch((err) => onToast(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoading(false));
  }, [onToast, selectedNic]);

  useEffect(() => {
    load();
  }, [load]);

  const activeAdapter = snap?.adapters.find((a) => a.name === selectedNic) ?? snap?.adapters[0] ?? null;

  useEffect(() => {
    if (!activeAdapter) return;
    setV4Primary(activeAdapter.ipv4_dns[0] ?? "");
    setV4Secondary(activeAdapter.ipv4_dns[1] ?? "");
    setV6Primary(activeAdapter.ipv6_dns[0] ?? "");
    setV6Secondary(activeAdapter.ipv6_dns[1] ?? "");
  }, [activeAdapter]);

  const runAction = async (key: string, fn: () => Promise<string>) => {
    setBusy(key);
    try {
      const msg = await fn();
      onToast(msg);
      load();
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  if (loading && !snap) {
    return <div className="h-64 animate-pulse surface-card" />;
  }

  return (
    <div className="space-y-4 overflow-y-auto pr-1">
      {!snap?.is_admin && (
        <div
          className="surface-card px-4 py-2.5 text-xs"
          style={{ borderColor: "var(--status-warning-border)", color: "var(--status-warning-text)" }}
        >
          Changing adapter DNS, TCP/IP stack, or system network tweaks requires Administrator privileges.
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="surface-card space-y-4 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Server className="h-4 w-4" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
              <span>DNS Configuration</span>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                disabled={!activeAdapter || busy !== null}
                onClick={() =>
                  activeAdapter &&
                  runAction("dns-apply", () =>
                    setAdapterDns(
                      activeAdapter.name,
                      [v4Primary, v4Secondary].filter((s) => s.trim().length > 0),
                      [v6Primary, v6Secondary].filter((s) => s.trim().length > 0),
                    ),
                  )
                }
                className="btn-primary h-7 cursor-pointer rounded-md px-3 text-xs font-medium disabled:opacity-50"
              >
                {busy === "dns-apply" ? "Applying..." : "Apply DNS"}
              </button>
              <button
                type="button"
                disabled={!activeAdapter || busy !== null}
                onClick={() =>
                  activeAdapter &&
                  runAction("dns-reset", () => resetAdapterDns(activeAdapter.name))
                }
                className="btn-secondary inline-flex h-7 cursor-pointer items-center gap-1 rounded-md px-2.5 text-xs disabled:opacity-50"
              >
                <RotateCcw className="h-3 w-3" aria-hidden="true" />
                <span>Reset DHCP</span>
              </button>
              <button
                type="button"
                onClick={load}
                className="btn-secondary inline-flex h-7 cursor-pointer items-center gap-1 rounded-md px-2.5 text-xs"
              >
                <RefreshCw className="h-3 w-3" aria-hidden="true" />
                <span>Refresh</span>
              </button>
            </div>
          </div>

          <label className="block space-y-1 text-xs">
            <span style={{ color: "var(--text-muted)" }}>Network Adapter</span>
            <select
              value={activeAdapter?.name ?? ""}
              onChange={(e) => setSelectedNic(e.target.value)}
              className="inset-box w-full px-3 py-2 text-xs focus:outline-none"
            >
              {(snap?.adapters ?? []).map((a) => (
                <option key={a.name} value={a.name}>
                  {a.name} ({a.status}) - {a.description}
                </option>
              ))}
            </select>
          </label>

          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
            {DNS_PRESETS.map((p) => {
              const active =
                v4Primary === (p.ipv4[0] ?? "") && v4Secondary === (p.ipv4[1] ?? "");
              return (
                <button
                  key={p.name}
                  type="button"
                  onClick={() => {
                    setV4Primary(p.ipv4[0] ?? "");
                    setV4Secondary(p.ipv4[1] ?? "");
                    setV6Primary(p.ipv6[0] ?? "");
                    setV6Secondary(p.ipv6[1] ?? "");
                  }}
                  className="btn-secondary flex min-w-0 cursor-pointer flex-col items-start justify-center rounded-lg px-2.5 py-2 text-left"
                  style={
                    active
                      ? { borderColor: "var(--accent)", background: "var(--accent-soft)" }
                      : undefined
                  }
                >
                  <span className="w-full truncate text-xs font-medium">{p.name}</span>
                  <span
                    className="w-full truncate font-mono text-[10.5px]"
                    style={{ color: "var(--text-muted)" }}
                  >
                    {p.subtitle}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="grid grid-cols-2 gap-2.5 text-xs">
            <label className="space-y-1">
              <span style={{ color: "var(--text-muted)" }}>IPv4 Primary</span>
              <input
                type="text"
                value={v4Primary}
                onChange={(e) => setV4Primary(e.target.value)}
                placeholder="1.1.1.1"
                className="inset-box w-full px-2.5 py-1.5 font-mono focus:outline-none"
              />
            </label>
            <label className="space-y-1">
              <span style={{ color: "var(--text-muted)" }}>IPv4 Secondary</span>
              <input
                type="text"
                value={v4Secondary}
                onChange={(e) => setV4Secondary(e.target.value)}
                placeholder="1.0.0.1"
                className="inset-box w-full px-2.5 py-1.5 font-mono focus:outline-none"
              />
            </label>
            <label className="space-y-1">
              <span style={{ color: "var(--text-muted)" }}>IPv6 Primary</span>
              <input
                type="text"
                value={v6Primary}
                onChange={(e) => setV6Primary(e.target.value)}
                placeholder="2606:4700:4700::1111"
                className="inset-box w-full px-2.5 py-1.5 font-mono focus:outline-none"
              />
            </label>
            <label className="space-y-1">
              <span style={{ color: "var(--text-muted)" }}>IPv6 Secondary</span>
              <input
                type="text"
                value={v6Secondary}
                onChange={(e) => setV6Secondary(e.target.value)}
                placeholder="2606:4700:4700::1001"
                className="inset-box w-full px-2.5 py-1.5 font-mono focus:outline-none"
              />
            </label>
          </div>
        </div>

        <div className="surface-card space-y-4 p-4">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Wrench className="h-4 w-4" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
            <span>Network Maintenance</span>
          </div>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            <button
              type="button"
              disabled={busy !== null}
              onClick={() => runAction("flush_dns", () => runNetworkAction("flush_dns"))}
              className="btn-secondary flex h-full min-w-0 cursor-pointer flex-col justify-center rounded-lg px-3 py-2.5 text-left text-xs font-medium disabled:opacity-50"
            >
              <div>Flush DNS</div>
              <div
                className="mt-0.5 truncate font-mono text-[11px] font-normal"
                style={{ color: "var(--text-muted)" }}
              >
                ipconfig /flushdns
              </div>
            </button>
            <button
              type="button"
              disabled={busy !== null}
              onClick={() => runAction("release_renew", () => runNetworkAction("release_renew"))}
              className="btn-secondary flex h-full min-w-0 cursor-pointer flex-col justify-center rounded-lg px-3 py-2.5 text-left text-xs font-medium disabled:opacity-50"
            >
              <div>Release / Renew IP</div>
              <div
                className="mt-0.5 truncate font-mono text-[11px] font-normal"
                style={{ color: "var(--text-muted)" }}
              >
                Refresh DHCP lease
              </div>
            </button>
            <button
              type="button"
              disabled={busy !== null}
              onClick={() =>
                onRequestRemediation({
                  title: "Reset TCP/IP Stack",
                  targetResource: "Windows TCP/IP Stack (netsh int ip reset)",
                  stateBefore: "Current TCP/IP interface parameters are active.",
                  stateAfter: "TCP/IP registry parameters reset to Windows defaults.",
                  sideEffects: "Briefly interrupts network connectivity; reboot recommended.",
                  requiredPrivilege: "Administrator",
                  rollbackPlan: "Re-apply static IP/DNS settings if previously customized.",
                  onApprove: async () => {
                    const msg = await runNetworkAction("reset_tcpip");
                    onToast(msg);
                  },
                })
              }
              className="btn-danger flex h-full min-w-0 cursor-pointer flex-col justify-center rounded-lg px-3 py-2.5 text-left text-xs font-medium disabled:opacity-50"
            >
              <div>Reset TCP/IP</div>
              <div className="mt-0.5 truncate font-mono text-[11px] font-normal opacity-80">
                netsh int ip reset
              </div>
            </button>
          </div>

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <button
              type="button"
              onClick={() => openNetworkSettings("settings").catch((err) => onToast(String(err)))}
              className="btn-secondary inline-flex h-9 w-full cursor-pointer items-center justify-center gap-1.5 rounded-lg px-3 text-xs font-medium"
            >
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Open Network Settings</span>
            </button>
            <button
              type="button"
              onClick={() => openNetworkSettings("adapters").catch((err) => onToast(String(err)))}
              className="btn-secondary inline-flex h-9 w-full cursor-pointer items-center justify-center gap-1.5 rounded-lg px-3 text-xs font-medium"
            >
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Open Adapter Settings</span>
            </button>
          </div>

          <div className="border-t pt-3" style={{ borderColor: "var(--border-subtle)" }}>
            <div className="mb-2.5 flex items-center gap-2 text-xs font-semibold" style={{ color: "var(--text-secondary)" }}>
              <Globe className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Reversible Network Tuning</span>
            </div>
            <div className="space-y-2">
              {(snap?.tweaks ?? []).map((t) => (
                <div
                  key={t.id}
                  className="inset-box flex items-center justify-between gap-3 px-3 py-2"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-medium">{t.title}</div>
                    <div className="truncate text-[11px]" style={{ color: "var(--text-muted)" }} title={t.description}>
                      {t.description}
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={t.applied}
                    disabled={busy !== null}
                    ariaLabel={`Toggle ${t.title}`}
                    onChange={() => runAction(t.id, () => toggleNetworkTweak(t.id, !t.applied))}
                    size="sm"
                  />
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
