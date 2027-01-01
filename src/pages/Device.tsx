import { useCallback, useEffect, useState } from "react";
import { BatteryCharging, Copy, FolderOpen, HardDrive, Laptop, Monitor, Network, RefreshCw, Save } from "lucide-react";
import { exportDriversBackup, getDeviceDetails, pickFolderDialog } from "../lib/tauri";
import type { DeviceDetails, DriverBackupResult } from "../types/maintenance";

interface DeviceProps {
  isAdmin: boolean;
  onToast: (msg: string) => void;
}

export function Device({ isAdmin, onToast }: DeviceProps) {
  const [details, setDetails] = useState<DeviceDetails | null>(null);
  const [backupFolder, setBackupFolder] = useState("");
  const [exporting, setExporting] = useState(false);
  const [backupResult, setBackupResult] = useState<DriverBackupResult | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(() => {
    setLoading(true);
    getDeviceDetails()
      .then(setDetails)
      .catch((err) => onToast(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoading(false));
  }, [onToast]);

  useEffect(() => {
    load();
  }, [load]);

  const copyText = (label: string, text: string) => {
    navigator.clipboard
      .writeText(text)
      .then(() => onToast(`Copied ${label} details.`))
      .catch(() => onToast("Clipboard unavailable."));
  };

  const handleSelectFolder = async () => {
    try {
      const picked = await pickFolderDialog();
      if (picked) setBackupFolder(picked);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleExportDrivers = async () => {
    if (!backupFolder.trim()) {
      onToast("Select a destination folder first.");
      return;
    }
    setExporting(true);
    setBackupResult(null);
    try {
      const res = await exportDriversBackup(backupFolder);
      setBackupResult(res);
      onToast(`Exported ${res.exported_inf_count} driver package(s).`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setExporting(false);
    }
  };

  if (loading && !details) {
    return <div className="h-64 animate-pulse surface-card" />;
  }

  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-4 overflow-y-auto pr-1">
      <div className="surface-card space-y-3 p-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <FolderOpen className="h-4 w-4" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
            <span>Drivers</span>
          </div>
          {!isAdmin && (
            <span className="font-mono text-xs" style={{ color: "var(--status-warning-text)" }}>
              Admin required for DISM export
            </span>
          )}
        </div>

        <input
          type="text"
          aria-label="Driver backup folder"
          placeholder="Select a folder"
          value={backupFolder}
          onChange={(e) => setBackupFolder(e.target.value)}
          className="inset-box w-full px-3 py-2 font-mono text-xs focus:outline-none"
        />

        <div className="flex flex-wrap items-center justify-end gap-2.5">
          <button
            type="button"
            onClick={handleSelectFolder}
            className="btn-secondary cursor-pointer rounded-lg px-3.5 py-1.5 text-xs font-medium"
          >
            Select
          </button>
          <span className="text-xs" style={{ color: "var(--text-muted)" }}>
            Drivers for Backup
          </span>
          <button
            type="button"
            disabled={exporting || !backupFolder.trim()}
            onClick={handleExportDrivers}
            className="btn-primary inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-medium disabled:opacity-50"
          >
            <Save className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{exporting ? "Exporting..." : "Export"}</span>
          </button>
        </div>

        {backupResult && (
          <div className="inset-box p-3 text-xs" style={{ color: "var(--status-secure-text)" }}>
            Exported {backupResult.exported_inf_count} `.inf` driver(s) to{" "}
            <span className="font-mono">{backupResult.destination_folder}</span>
          </div>
        )}
      </div>

      {details && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="surface-card space-y-2.5 p-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold">
                <Laptop className="h-4 w-4" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
                <span>System & Board</span>
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() =>
                    copyText(
                      "System",
                      `Hostname: ${details.hostname}\nOS: ${details.os_version} (${details.os_build})\nArch: ${details.architecture}\nBoard: ${details.motherboard}\nBIOS: ${details.bios_version}`,
                    )
                  }
                  className="btn-secondary inline-flex h-7 cursor-pointer items-center gap-1 rounded-md px-2 text-xs"
                >
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  <span>Copy</span>
                </button>
                <button
                  type="button"
                  onClick={load}
                  aria-label="Refresh device info"
                  className="btn-secondary flex h-7 w-7 cursor-pointer items-center justify-center rounded-md"
                >
                  <RefreshCw className="h-3 w-3" aria-hidden="true" />
                </button>
              </div>
            </div>
            <div className="space-y-1.5 text-xs">
              <div className="flex justify-between gap-2"><span style={{ color: "var(--text-muted)" }}>Hostname</span><span className="font-mono">{details.hostname}</span></div>
              <div className="flex justify-between gap-2"><span style={{ color: "var(--text-muted)" }}>OS</span><span className="text-right">{details.os_version}</span></div>
              <div className="flex justify-between gap-2"><span style={{ color: "var(--text-muted)" }}>Build</span><span className="font-mono">{details.os_build} ({details.architecture})</span></div>
              <div className="flex justify-between gap-2"><span style={{ color: "var(--text-muted)" }}>Motherboard</span><span className="text-right">{details.motherboard}</span></div>
              <div className="flex justify-between gap-2"><span style={{ color: "var(--text-muted)" }}>BIOS</span><span className="font-mono">{details.bios_version}</span></div>
            </div>
          </div>

          <div className="surface-card space-y-2.5 p-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold">
                <Monitor className="h-4 w-4" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
                <span>Processor, Memory & GPU</span>
              </div>
              <button
                type="button"
                onClick={() =>
                  copyText(
                    "Compute",
                    `CPU: ${details.cpu_brand} (${details.cpu_cores} logical)\nRAM: ${details.total_memory_mb} MB\nGPUs: ${details.gpus.map((g) => `${g.name} (${g.driver_version})`).join(", ")}`,
                  )
                }
                className="btn-secondary inline-flex h-7 cursor-pointer items-center gap-1 rounded-md px-2 text-xs"
              >
                <Copy className="h-3 w-3" aria-hidden="true" />
                <span>Copy</span>
              </button>
            </div>
            <div className="space-y-1.5 text-xs">
              <div className="flex justify-between gap-2"><span style={{ color: "var(--text-muted)" }}>CPU</span><span className="text-right">{details.cpu_brand} ({details.cpu_cores} threads)</span></div>
              <div className="flex justify-between gap-2"><span style={{ color: "var(--text-muted)" }}>Memory</span><span className="font-mono">{Math.round(details.total_memory_mb / 1024)} GB ({details.total_memory_mb.toLocaleString()} MB)</span></div>
              {details.gpus.map((g, idx) => (
                <div key={`${g.name}-${idx}`} className="flex justify-between gap-2">
                  <span style={{ color: "var(--text-muted)" }}>GPU {details.gpus.length > 1 ? idx + 1 : ""}</span>
                  <span className="text-right">{g.name} <span className="font-mono opacity-80">({g.driver_version})</span></span>
                </div>
              ))}
            </div>
          </div>

          <div className="surface-card space-y-2.5 p-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold">
                <HardDrive className="h-4 w-4" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
                <span>Physical Storage</span>
              </div>
              <button
                type="button"
                onClick={() =>
                  copyText(
                    "Storage",
                    details.storage.map((d) => `${d.model} (${d.size_gb} GB)`).join("\n") || "None",
                  )
                }
                className="btn-secondary inline-flex h-7 cursor-pointer items-center gap-1 rounded-md px-2 text-xs"
              >
                <Copy className="h-3 w-3" aria-hidden="true" />
                <span>Copy</span>
              </button>
            </div>
            <div className="space-y-1.5 text-xs">
              {details.storage.length === 0 ? (
                <div style={{ color: "var(--text-muted)" }}>No physical disk metadata available.</div>
              ) : (
                details.storage.map((d, idx) => (
                  <div key={`${d.model}-${idx}`} className="inset-box flex items-center justify-between px-3 py-2">
                    <span className="truncate font-medium">{d.model}</span>
                    <span className="shrink-0 font-mono" style={{ color: "var(--text-muted)" }}>
                      {d.size_gb} GB
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="surface-card space-y-2.5 p-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold">
                <Network className="h-4 w-4" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
                <span>Network Adapters</span>
              </div>
              <button
                type="button"
                onClick={() =>
                  copyText(
                    "Network",
                    details.network_adapters
                      .map((n) => `${n.name} - ${n.description} (${n.mac_address})`)
                      .join("\n") || "None",
                  )
                }
                className="btn-secondary inline-flex h-7 cursor-pointer items-center gap-1 rounded-md px-2 text-xs"
              >
                <Copy className="h-3 w-3" aria-hidden="true" />
                <span>Copy</span>
              </button>
            </div>
            <div className="space-y-1.5 text-xs">
              {details.network_adapters.length === 0 ? (
                <div style={{ color: "var(--text-muted)" }}>No physical adapters detected.</div>
              ) : (
                details.network_adapters.map((n) => (
                  <div key={n.name} className="inset-box flex items-center justify-between gap-2 px-3 py-2">
                    <div className="min-w-0">
                      <div className="truncate font-medium">{n.name}</div>
                      <div className="truncate text-[11px]" style={{ color: "var(--text-muted)" }}>{n.description}</div>
                    </div>
                    <span className="shrink-0 font-mono text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      {n.mac_address}
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="surface-card space-y-3 p-4 lg:col-span-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold">
                <BatteryCharging className="h-4 w-4" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
                <span>Battery</span>
                {details.battery.present && details.battery.device_id && (
                  <span className="font-mono text-[11px] font-normal" style={{ color: "var(--text-muted)" }}>
                    ({details.battery.device_id})
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={() => {
                  const b = details.battery;
                  const text = b.present
                    ? [
                        `${b.name} (${b.device_id || "Battery"})`,
                        `Status: ${b.status}`,
                        `Charge: ${b.charge_percent !== null ? `${b.charge_percent}%` : "N/A"}`,
                        `Health: ${b.health_percent !== null ? `${b.health_percent}%` : "N/A"}`,
                        `Design Capacity: ${b.design_capacity_mwh !== null ? `${b.design_capacity_mwh} mWh` : "N/A"}`,
                        `Full Charge: ${b.full_charge_capacity_mwh !== null ? `${b.full_charge_capacity_mwh} mWh` : "N/A"}`,
                        `Cycle Count: ${b.cycle_count ?? "N/A"}`,
                        `Chemistry: ${b.chemistry}`,
                        `Voltage: ${b.design_voltage_mv !== null ? `${b.design_voltage_mv} mV` : "N/A"}`,
                      ].join(" | ")
                    : `${b.name} | ${b.status}`;
                  copyText("Battery", text);
                }}
                className="btn-secondary inline-flex h-7 cursor-pointer items-center gap-1 rounded-md px-2 text-xs"
              >
                <Copy className="h-3 w-3" aria-hidden="true" />
                <span>Copy</span>
              </button>
            </div>

            {!details.battery.present ? (
              <div className="inset-box flex items-center justify-between px-3 py-2.5 text-xs">
                <span style={{ color: "var(--text-secondary)" }}>No battery detected (Desktop / AC Power)</span>
                <span className="font-mono" style={{ color: "var(--text-muted)" }}>
                  {details.battery.status}
                </span>
              </div>
            ) : (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-medium">
                    {details.battery.name}
                    {details.battery.manufacturer ? ` • ${details.battery.manufacturer}` : ""}
                  </span>
                  <span className="font-mono" style={{ color: "var(--text-secondary)" }}>
                    {details.battery.status}
                    {details.battery.charge_percent !== null ? ` • ${details.battery.charge_percent}%` : ""}
                  </span>
                </div>

                {details.battery.charge_percent !== null && (
                  <div className="space-y-1">
                    <div className="h-1.5 w-full overflow-hidden rounded-full" style={{ background: "var(--bg-inset)" }}>
                      <div
                        className="h-full transition-all"
                        style={{
                          width: `${Math.min(100, details.battery.charge_percent)}%`,
                          background:
                            details.battery.charge_percent <= 20
                              ? "var(--status-critical-bar)"
                              : "var(--accent)",
                        }}
                      />
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-2 gap-2.5 text-xs sm:grid-cols-4">
                  <div className="inset-box px-3 py-2">
                    <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Status</div>
                    <div className="mt-0.5 truncate font-mono font-semibold">{details.battery.status}</div>
                  </div>
                  <div className="inset-box px-3 py-2">
                    <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Charge</div>
                    <div className="mt-0.5 font-mono font-semibold">
                      {details.battery.charge_percent !== null ? `${details.battery.charge_percent}%` : "N/A"}
                    </div>
                  </div>
                  <div className="inset-box px-3 py-2">
                    <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Battery Health</div>
                    <div
                      className="mt-0.5 font-mono font-semibold"
                      style={{
                        color:
                          details.battery.health_percent === null
                            ? undefined
                            : details.battery.health_percent >= 80
                              ? "var(--status-secure-text)"
                              : details.battery.health_percent >= 60
                                ? "var(--status-warning-text)"
                                : "var(--status-critical-text)",
                      }}
                    >
                      {details.battery.health_percent !== null ? `${details.battery.health_percent}%` : "N/A"}
                    </div>
                  </div>
                  <div className="inset-box px-3 py-2">
                    <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Cycle Count</div>
                    <div className="mt-0.5 font-mono font-semibold">
                      {details.battery.cycle_count !== null ? details.battery.cycle_count : "N/A"}
                    </div>
                  </div>
                  <div className="inset-box px-3 py-2">
                    <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Design Capacity</div>
                    <div className="mt-0.5 font-mono font-semibold">
                      {details.battery.design_capacity_mwh !== null
                        ? `${details.battery.design_capacity_mwh.toLocaleString()} mWh`
                        : "N/A"}
                    </div>
                  </div>
                  <div className="inset-box px-3 py-2">
                    <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Full Charge Capacity</div>
                    <div className="mt-0.5 font-mono font-semibold">
                      {details.battery.full_charge_capacity_mwh !== null
                        ? `${details.battery.full_charge_capacity_mwh.toLocaleString()} mWh`
                        : "N/A"}
                    </div>
                  </div>
                  <div className="inset-box px-3 py-2">
                    <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Chemistry & Voltage</div>
                    <div className="mt-0.5 truncate font-mono font-semibold">
                      {details.battery.chemistry}
                      {details.battery.design_voltage_mv !== null
                        ? ` • ${(details.battery.design_voltage_mv / 1000).toFixed(2)}V`
                        : ""}
                    </div>
                  </div>
                  <div className="inset-box px-3 py-2">
                    <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Est. Runtime / Remaining</div>
                    <div className="mt-0.5 truncate font-mono font-semibold">
                      {details.battery.estimated_runtime_min !== null
                        ? `${Math.floor(details.battery.estimated_runtime_min / 60)}h ${details.battery.estimated_runtime_min % 60}m`
                        : details.battery.remaining_capacity_mwh !== null
                          ? `AC • ${details.battery.remaining_capacity_mwh.toLocaleString()} mWh`
                          : "Plugged In (AC)"}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
