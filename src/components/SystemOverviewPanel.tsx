import { memo, useEffect, useId, useMemo, useState } from "react";
import {
  ArrowDown,
  ArrowRight,
  ArrowUp,
  Cpu,
  HardDrive,
  MemoryStick,
  Monitor,
} from "lucide-react";
import { getCached } from "../lib/cache";
import { getDeviceDetails, getLiveSystemMetrics } from "../lib/tauri";
import type { DeviceDetails, LiveSystemMetrics } from "../types/maintenance";
import type { SystemInventory } from "../types/security";

interface SystemOverviewPanelProps {
  inventory: SystemInventory | null;
  onNavigate: (tab: string) => void;
  active?: boolean;
}

const MAX_SAMPLES = 40;

function appendSample(prev: number[], next: number): number[] {
  const padded = prev.length === 0 ? Array<number>(MAX_SAMPLES - 1).fill(next) : prev;
  const merged = [...padded, next];
  return merged.length > MAX_SAMPLES ? merged.slice(merged.length - MAX_SAMPLES) : merged;
}

function formatUptime(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

function buildPoints(samples: number[], maxVal: number): string {
  const list = samples.length > 1 ? samples : [0, 0];
  const denom = Math.max(1, list.length - 1);
  const scale = maxVal > 0 ? maxVal : 1;
  return list
    .map((val, idx) => {
      const x = (idx / denom) * 100;
      const clamped = Math.max(0, Math.min(scale, val));
      const y = 96 - (clamped / scale) * 86;
      return `${x.toFixed(2)},${y.toFixed(2)}`;
    })
    .join(" ");
}

const Sparkline = memo(function Sparkline({
  samples,
  maxVal = 100,
  stroke,
  secondarySamples,
  secondaryStroke,
}: {
  samples: number[];
  maxVal?: number;
  stroke: string;
  secondarySamples?: number[];
  secondaryStroke?: string;
}) {
  const gradId = useId();
  const primaryPoints = buildPoints(samples, maxVal);
  const areaPoints = `0,100 ${primaryPoints} 100,100`;
  const secondaryPoints = secondarySamples ? buildPoints(secondarySamples, maxVal) : null;

  return (
    <svg
      viewBox="0 0 100 100"
      preserveAspectRatio="none"
      aria-hidden="true"
      className="pointer-events-none absolute inset-x-0 bottom-0 h-[68px] w-full"
    >
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={stroke} stopOpacity="0.28" />
          <stop offset="100%" stopColor={stroke} stopOpacity="0.02" />
        </linearGradient>
      </defs>
      <polygon points={areaPoints} fill={`url(#${gradId})`} />
      <polyline
        fill="none"
        stroke={stroke}
        strokeWidth="1.6"
        vectorEffect="non-scaling-stroke"
        points={primaryPoints}
      />
      {secondaryPoints && secondaryStroke && (
        <polyline
          fill="none"
          stroke={secondaryStroke}
          strokeWidth="1.4"
          vectorEffect="non-scaling-stroke"
          points={secondaryPoints}
        />
      )}
    </svg>
  );
});

export function SystemOverviewPanel({ inventory, onNavigate, active = true }: SystemOverviewPanelProps) {
  const [latest, setLatest] = useState<LiveSystemMetrics | null>(null);
  const [device, setDevice] = useState<DeviceDetails | null>(() => getCached<DeviceDetails>("device_details", 120_000) ?? null);
  const [cpuHist, setCpuHist] = useState<number[]>([]);
  const [ramHist, setRamHist] = useState<number[]>([]);
  const [diskHist, setDiskHist] = useState<number[]>([]);
  const [netUpHist, setNetUpHist] = useState<number[]>([]);
  const [netDownHist, setNetDownHist] = useState<number[]>([]);

  useEffect(() => {
    if (!active) return;

    let mounted = true;
    let inFlight = false;

    if (!getCached<DeviceDetails>("device_details", 120_000)) {
      getDeviceDetails()
        .then((d) => {
          if (mounted) setDevice(d);
        })
        .catch(() => {});
    }

    const sample = () => {
      if (!mounted || inFlight || document.hidden) return;
      inFlight = true;
      getLiveSystemMetrics()
        .then((m) => {
          if (!mounted) return;
          setLatest(m);
          setCpuHist((prev) => appendSample(prev, m.cpu_usage_pct));
          setRamHist((prev) => appendSample(prev, m.ram_usage_pct));
          setDiskHist((prev) => appendSample(prev, m.disk_usage_pct));
          setNetUpHist((prev) => appendSample(prev, m.net_up_mbps));
          setNetDownHist((prev) => appendSample(prev, m.net_down_mbps));
        })
        .catch(() => {})
        .finally(() => {
          inFlight = false;
        });
    };

    sample();
    const timer = window.setInterval(sample, 1000);
    return () => {
      mounted = false;
      window.clearInterval(timer);
    };
  }, [active]);

  const netMax = Math.max(1, ...netUpHist, ...netDownHist);
  const uptimeSeconds = latest?.uptime_seconds ?? inventory?.uptime_seconds ?? 0;

  const osVersion = device?.os_version ?? inventory?.os_version ?? "Detecting...";
  const osBuild = device?.os_build ?? inventory?.os_build ?? "-";
  const arch = device?.architecture ?? inventory?.architecture ?? "-";
  const cpuBrand = device?.cpu_brand ?? inventory?.cpu_brand ?? "Detecting...";
  const cpuCores = device?.cpu_cores ?? inventory?.cpu_cores ?? latest?.cpu_cores ?? 0;
  const totalRamGb = device
    ? (device.total_memory_mb / 1024).toFixed(1)
    : inventory
      ? (inventory.total_memory_mb / 1024).toFixed(1)
      : latest
        ? latest.ram_total_gb.toFixed(1)
        : "-";
  const hostname = device?.hostname ?? inventory?.hostname ?? "-";
  const primaryGpu = device?.gpus[0];
  const gpuLabel = primaryGpu ? primaryGpu.name : device ? "No discrete GPU detected" : "Detecting...";
  const gpuSub = primaryGpu?.driver_version
    ? `Driver ${primaryGpu.driver_version}`
    : device
      ? `${device.gpus.length} adapter(s)`
      : "Loading GPU info...";
  const primaryStorage = device?.storage[0];
  const totalStorageGb = device?.storage.reduce((acc, s) => acc + s.size_gb, 0) ?? 0;
  const storageLabel = primaryStorage
    ? primaryStorage.model
    : device
      ? "No physical drives listed"
      : "Detecting...";
  const storageSub = device
    ? `${device.storage.length} drive(s) • ${totalStorageGb} GB total`
    : inventory
      ? `${inventory.disks.length} mounted volume(s)`
      : "Loading storage info...";

  const specItems = useMemo(
    () => [
      {
        label: "Operating System",
        value: osVersion,
        sub: `Build ${osBuild} • ${arch}`,
      },
      {
        label: "Processor",
        value: cpuBrand,
        sub: `${cpuCores} logical cores`,
      },
      {
        label: "Memory",
        value: `${totalRamGb} GB RAM`,
        sub: `Host: ${hostname}`,
      },
      {
        label: "Graphics",
        value: gpuLabel,
        sub: gpuSub,
      },
      {
        label: "Motherboard & BIOS",
        value: device?.motherboard ?? "Detecting...",
        sub: device?.bios_version ? `BIOS ${device.bios_version}` : "Loading firmware info...",
      },
      {
        label: "Storage",
        value: storageLabel,
        sub: storageSub,
      },
    ],
    [osVersion, osBuild, arch, cpuBrand, cpuCores, totalRamGb, hostname, gpuLabel, gpuSub, device, storageLabel, storageSub],
  );

  return (
    <div className="space-y-4">
      <section className="space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold">System Overview</h2>
          <span className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>
            Uptime {formatUptime(uptimeSeconds)}
          </span>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <div className="surface-card relative flex h-[132px] flex-col justify-between overflow-hidden p-4">
            <div className="relative z-10 flex items-center gap-2 text-xs font-medium">
              <Cpu className="h-4 w-4 shrink-0" style={{ color: "var(--text-secondary)" }} aria-hidden="true" />
              <span>CPU Usage</span>
            </div>
            <div className="relative z-10 flex items-baseline justify-between gap-2">
              <span className="font-mono text-xl font-bold">
                {latest ? `${Math.round(latest.cpu_usage_pct)}%` : "-"}
              </span>
              <span className="font-mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                {cpuCores} threads
              </span>
            </div>
            <Sparkline samples={cpuHist} stroke="var(--accent)" />
          </div>

          <div className="surface-card relative flex h-[132px] flex-col justify-between overflow-hidden p-4">
            <div className="relative z-10 flex items-center gap-2 text-xs font-medium">
              <MemoryStick className="h-4 w-4 shrink-0" style={{ color: "var(--text-secondary)" }} aria-hidden="true" />
              <span>RAM Usage</span>
            </div>
            <div className="relative z-10 flex items-baseline justify-between gap-2">
              <span className="font-mono text-xl font-bold">
                {latest ? `${Math.round(latest.ram_usage_pct)}%` : "-"}
              </span>
              <span className="font-mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                {latest ? `${latest.ram_used_gb.toFixed(1)} / ${latest.ram_total_gb.toFixed(1)} GB` : "-"}
              </span>
            </div>
            <Sparkline samples={ramHist} stroke="var(--accent)" />
          </div>

          <div className="surface-card relative flex h-[132px] flex-col justify-between overflow-hidden p-4">
            <div className="relative z-10 flex items-center gap-2 text-xs font-medium">
              <HardDrive className="h-4 w-4 shrink-0" style={{ color: "var(--text-secondary)" }} aria-hidden="true" />
              <span>Disk Usage</span>
            </div>
            <div className="relative z-10 flex items-baseline justify-between gap-2">
              <span className="font-mono text-xl font-bold">
                {latest ? `${Math.round(latest.disk_usage_pct)}%` : "-"}
              </span>
              <span className="font-mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                {latest ? `${latest.disk_used_gb.toFixed(0)} / ${latest.disk_total_gb.toFixed(0)} GB` : "-"}
              </span>
            </div>
            <Sparkline samples={diskHist} stroke="var(--accent)" />
          </div>

          <div className="surface-card relative flex h-[132px] flex-col justify-between overflow-hidden p-4">
            <div className="relative z-10 flex items-center gap-2 text-xs font-medium">
              <Monitor className="h-4 w-4 shrink-0" style={{ color: "var(--text-secondary)" }} aria-hidden="true" />
              <span>Network Usage</span>
            </div>
            <div className="relative z-10 space-y-0.5 font-mono text-xs">
              <div className="flex items-center gap-1.5">
                <ArrowUp className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--status-warning-text)" }} aria-hidden="true" />
                <span>{latest ? `${latest.net_up_mbps.toFixed(1)} Mb/s` : "0.0 Mb/s"}</span>
              </div>
              <div className="flex items-center gap-1.5">
                <ArrowDown className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
                <span>{latest ? `${latest.net_down_mbps.toFixed(1)} Mb/s` : "0.0 Mb/s"}</span>
              </div>
            </div>
            <Sparkline
              samples={netDownHist}
              maxVal={netMax}
              stroke="var(--accent)"
              secondarySamples={netUpHist}
              secondaryStroke="var(--status-warning-text)"
            />
          </div>
        </div>
      </section>

      <section className="surface-card p-4">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold">PC Specifications</h2>
          <button
            type="button"
            onClick={() => onNavigate("device")}
            className="inline-flex cursor-pointer items-center gap-1 text-xs font-medium hover:underline"
            style={{ color: "var(--accent-text)" }}
          >
            <span>Full Device Info</span>
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
        <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {specItems.map((spec) => (
            <div key={spec.label} className="inset-box px-3 py-2.5">
              <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                {spec.label}
              </div>
              <div className="mt-0.5 truncate text-xs font-semibold" title={spec.value}>
                {spec.value}
              </div>
              <div className="mt-0.5 truncate font-mono text-[11px]" style={{ color: "var(--text-secondary)" }} title={spec.sub}>
                {spec.sub}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
