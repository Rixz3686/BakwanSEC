import { useRef, useState } from "react";
import {
  Activity,
  BatteryCharging,
  CheckCircle2,
  Cpu,
  HardDrive,
  ScrollText,
  ShieldAlert,
  Square,
  Wrench,
  XCircle,
} from "lucide-react";
import type { RemediationPreview } from "../components/RemediationModal";
import { cancelRepairOperation, launchDiagnosticTool, runRepairStep } from "../lib/tauri";
import type { RepairStepResult } from "../types/maintenance";

interface RepairProps {
  isAdmin: boolean;
  onRequestRemediation: (preview: RemediationPreview) => void;
  onToast: (msg: string) => void;
}

type StepId = "dism" | "sfc" | "chkdsk";
type StepState = "idle" | "running" | "ok" | "warning" | "error";

const STEPS: { id: StepId; label: string; desc: string }[] = [
  { id: "dism", label: "DISM", desc: "Windows component store & image health" },
  { id: "sfc", label: "SFC", desc: "Protected Windows system files" },
  { id: "chkdsk", label: "CHKDSK", desc: "System drive (C:) filesystem check" },
];

export function Repair({ isAdmin, onRequestRemediation, onToast }: RepairProps) {
  const [stepStates, setStepStates] = useState<Record<StepId, StepState>>({
    dism: "idle",
    sfc: "idle",
    chkdsk: "idle",
  });
  const [results, setResults] = useState<Partial<Record<StepId, RepairStepResult>>>({});
  const [running, setRunning] = useState(false);
  const [showLogs, setShowLogs] = useState(false);
  const [lastChecked, setLastChecked] = useState<string | null>(() =>
    window.localStorage.getItem("bakwansec_repair_last_checked"),
  );
  const cancelRef = useRef(false);

  const executeWorkflow = async (repairMode: boolean) => {
    cancelRef.current = false;
    setRunning(true);
    setResults({});
    setStepStates({ dism: "idle", sfc: "idle", chkdsk: "idle" });

    for (const s of STEPS) {
      if (cancelRef.current) break;
      setStepStates((prev) => ({ ...prev, [s.id]: "running" }));
      try {
        const res = await runRepairStep(s.id, repairMode);
        if (cancelRef.current) {
          setStepStates((prev) => ({ ...prev, [s.id]: "idle" }));
          break;
        }
        setResults((prev) => ({ ...prev, [s.id]: res }));
        setStepStates((prev) => ({ ...prev, [s.id]: res.status }));
        if (res.reboot_required) {
          onToast("CHKDSK scheduled for next system restart.");
        }
      } catch (err) {
        if (cancelRef.current) {
          setStepStates((prev) => ({ ...prev, [s.id]: "idle" }));
          break;
        }
        const msg = err instanceof Error ? err.message : String(err);
        setResults((prev) => ({
          ...prev,
          [s.id]: {
            step_id: s.id,
            status: "error",
            exit_code: -1,
            output: msg,
            reboot_required: false,
          },
        }));
        setStepStates((prev) => ({ ...prev, [s.id]: "error" }));
      }
    }
    setRunning(false);
    if (cancelRef.current) {
      onToast("Repair workflow stopped.");
    } else {
      const stamp = new Date().toISOString();
      window.localStorage.setItem("bakwansec_repair_last_checked", stamp);
      setLastChecked(stamp);
      onToast(repairMode ? "System repair workflow finished." : "System health scan finished.");
    }
  };

  const handleStop = async () => {
    cancelRef.current = true;
    try {
      const msg = await cancelRepairOperation();
      onToast(msg);
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRepairClick = () => {
    onRequestRemediation({
      title: "Run System Health Repair (DISM + SFC + CHKDSK)",
      targetResource: "Windows Image, System Files, and Drive C:",
      stateBefore: "System files and image checked without modifications.",
      stateAfter: "Runs DISM /RestoreHealth, SFC /scannow, and schedules CHKDSK C: /f.",
      sideEffects: "May take several minutes; CHKDSK /f schedules a check on next reboot.",
      requiredPrivilege: "Administrator",
      rollbackPlan: "System restore or DISM component store rollback if needed.",
      onApprove: () => executeWorkflow(true),
    });
  };

  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-4 overflow-y-auto pr-1">
      {!isAdmin && (
        <div
          className="surface-card shrink-0 px-4 py-2.5 text-xs"
          style={{ borderColor: "var(--status-warning-border)", color: "var(--status-warning-text)" }}
        >
          DISM, SFC, and CHKDSK require Administrator privileges.
        </div>
      )}

      <div className="surface-card space-y-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-sm font-semibold">System Integrity Workflow</div>
            <div className="mt-0.5 text-xs" style={{ color: "var(--text-muted)" }}>
              Runs DISM, SFC, and CHKDSK sequentially on Windows image, system files, and C: drive.
            </div>
            <div className="mt-1 font-mono text-[11px]" style={{ color: "var(--text-secondary)" }}>
              Last checked: {lastChecked ? new Date(lastChecked).toLocaleString() : "Never"}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {running && (
              <button
                type="button"
                onClick={handleStop}
                className="btn-danger inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium"
              >
                <Square className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Stop</span>
              </button>
            )}
            <button
              type="button"
              disabled={running}
              onClick={() => executeWorkflow(false)}
              className="btn-secondary inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium disabled:opacity-50"
            >
              <Activity className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{running ? "Running..." : "Scan Health"}</span>
            </button>
            <button
              type="button"
              disabled={running}
              onClick={handleRepairClick}
              className="btn-primary inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium disabled:opacity-50"
            >
              <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Repair System</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          {STEPS.map((s) => {
            const st = stepStates[s.id];
            const res = results[s.id];
            return (
              <div key={s.id} className="inset-box space-y-1.5 p-3.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-semibold">{s.label}</span>
                  {st === "ok" && <CheckCircle2 className="h-4 w-4" style={{ color: "var(--status-secure-text)" }} />}
                  {st === "warning" && <ShieldAlert className="h-4 w-4" style={{ color: "var(--status-warning-text)" }} />}
                  {st === "error" && <XCircle className="h-4 w-4" style={{ color: "var(--status-critical-text)" }} />}
                  {st === "running" && <Activity className="h-4 w-4 animate-spin" style={{ color: "var(--accent-text)" }} />}
                </div>
                <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                  {s.desc}
                </div>
                <div className="font-mono text-[11px]" style={{ color: "var(--text-secondary)" }}>
                  {st === "idle" && "Ready"}
                  {st === "running" && "Running..."}
                  {st !== "idle" && st !== "running" && `Exit ${res?.exit_code ?? 0}${res?.reboot_required ? " (Reboot scheduled)" : ""}`}
                </div>
              </div>
            );
          })}
        </div>

        {Object.keys(results).length > 0 && (
          <div>
            <button
              type="button"
              onClick={() => setShowLogs((v) => !v)}
              className="btn-secondary cursor-pointer rounded-md px-3 py-1.5 text-xs font-medium"
            >
              {showLogs ? "Hide Technical Output" : "Show Technical Output"}
            </button>
            {showLogs && (
              <pre
                className="inset-box mt-2 max-h-64 overflow-auto p-3 font-mono text-[11px] whitespace-pre-wrap"
                style={{ color: "var(--text-secondary)" }}
              >
                {STEPS.map((s) => {
                  const r = results[s.id];
                  return r ? `=== ${s.label} (exit ${r.exit_code}) ===\n${r.output}\n` : "";
                }).join("\n")}
              </pre>
            )}
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {[
          { id: "battery_report", label: "Battery Health Report", sub: "powercfg /batteryreport", icon: BatteryCharging },
          { id: "memory_diag", label: "Memory Diagnostics", sub: "Launch mdsched.exe", icon: Cpu },
          { id: "disk_optimize", label: "Optimize Drives", sub: "Launch dfrgui.exe", icon: HardDrive },
          { id: "event_viewer", label: "Event Viewer", sub: "Launch eventvwr.msc", icon: ScrollText },
        ].map((tool) => {
          const Icon = tool.icon;
          return (
            <button
              key={tool.id}
              type="button"
              onClick={() =>
                launchDiagnosticTool(tool.id)
                  .then((msg) => onToast(msg))
                  .catch((err) => onToast(err instanceof Error ? err.message : String(err)))
              }
              className="surface-card flex cursor-pointer items-center gap-3 p-4 text-left transition-colors hover:border-[var(--accent)]"
            >
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg" style={{ background: "var(--accent-soft)", color: "var(--accent-text)" }}>
                <Icon className="h-4 w-4" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <div className="truncate text-xs font-semibold">{tool.label}</div>
                <div className="truncate font-mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                  {tool.sub}
                </div>
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
}
