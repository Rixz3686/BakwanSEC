import { useCallback, useEffect, useState } from "react";
import { Plus, RefreshCw, Shield, X, Zap } from "lucide-react";
import { SystemTweaksPanel } from "../components/SystemTweaksPanel";
import {
  addUltimatePowerPlan,
  createCustomPowerPlan,
  getOptimizeControls,
  setActivePowerPlan,
  setWindowsUpdateMode,
} from "../lib/tauri";
import type { OptimizeControlsSnapshot } from "../types/maintenance";

interface OptimizeProps {
  isAdmin: boolean;
  onToast: (msg: string) => void;
}

const UPDATE_MODES: { value: string; label: string }[] = [
  { value: "Default", label: "Default (Automatic)" },
  { value: "Security", label: "Security Only (365d feature defer)" },
  { value: "Manually", label: "Manual Notification" },
  { value: "Disabled", label: "Disabled" },
];

export function Optimize({ isAdmin, onToast }: OptimizeProps) {
  const [controls, setControls] = useState<OptimizeControlsSnapshot | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [showCreatePlan, setShowCreatePlan] = useState(false);
  const [planName, setPlanName] = useState("");
  const [baseGuid, setBaseGuid] = useState("");

  const loadControls = useCallback(() => {
    getOptimizeControls()
      .then((data) => {
        setControls(data);
        if (!baseGuid && data.power_plans.length > 0) {
          const active = data.power_plans.find((p) => p.active) ?? data.power_plans[0];
          setBaseGuid(active.guid);
        }
      })
      .catch((err) => onToast(err instanceof Error ? err.message : String(err)));
  }, [baseGuid, onToast]);

  useEffect(() => {
    loadControls();
  }, [loadControls]);

  const activePlan = controls?.power_plans.find((p) => p.active);

  const handlePlanChange = async (guid: string) => {
    setBusy("plan");
    try {
      const msg = await setActivePowerPlan(guid);
      onToast(msg);
      loadControls();
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  const handleAddUltimate = async () => {
    setBusy("ultimate");
    try {
      const msg = await addUltimatePowerPlan();
      onToast(msg);
      loadControls();
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  const handleCreatePlan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!baseGuid || !planName.trim()) return;
    setBusy("create");
    try {
      const msg = await createCustomPowerPlan(baseGuid, planName.trim());
      onToast(msg);
      setPlanName("");
      setShowCreatePlan(false);
      loadControls();
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  const handleUpdateModeChange = async (mode: string) => {
    if (!isAdmin) {
      onToast("Administrator privileges required to change Windows Update policy.");
      return;
    }
    setBusy("wu");
    try {
      const msg = await setWindowsUpdateMode(mode);
      onToast(msg);
      loadControls();
    } catch (err) {
      onToast(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-4">
      <div className="grid shrink-0 grid-cols-1 gap-3 lg:grid-cols-2">
        <div className="surface-card space-y-2.5 p-3.5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-semibold">
              <Zap className="h-3.5 w-3.5" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
              <span>Power Plan</span>
            </div>
            <button
              type="button"
              onClick={loadControls}
              aria-label="Refresh power plans"
              className="btn-secondary flex h-6 w-6 cursor-pointer items-center justify-center rounded-md"
            >
              <RefreshCw className="h-3 w-3" aria-hidden="true" />
            </button>
          </div>
          <select
            aria-label="Active power plan"
            disabled={busy !== null || !controls}
            value={activePlan?.guid ?? ""}
            onChange={(e) => handlePlanChange(e.target.value)}
            className="inset-box min-h-[32px] w-full px-2.5 text-xs focus:outline-none"
          >
            {(controls?.power_plans ?? []).map((p) => (
              <option key={p.guid} value={p.guid}>
                {p.name}
              </option>
            ))}
          </select>
          <div className="flex flex-wrap gap-1.5">
            <button
              type="button"
              disabled={busy !== null}
              onClick={handleAddUltimate}
              className="btn-secondary inline-flex cursor-pointer items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-medium disabled:opacity-50"
            >
              <Plus className="h-3 w-3" aria-hidden="true" />
              <span>Ultimate Performance</span>
            </button>
            <button
              type="button"
              disabled={busy !== null}
              onClick={() => setShowCreatePlan(true)}
              className="btn-secondary inline-flex cursor-pointer items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-medium disabled:opacity-50"
            >
              <Plus className="h-3 w-3" aria-hidden="true" />
              <span>Create Plan</span>
            </button>
          </div>
        </div>

        <div className="surface-card space-y-2.5 p-3.5">
          <div className="flex items-center gap-2 text-xs font-semibold">
            <Shield className="h-3.5 w-3.5" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
            <span>Windows Updates Mode</span>
          </div>
          <select
            aria-label="Windows Updates Mode"
            disabled={busy !== null || !controls}
            value={controls?.windows_update_mode ?? "Default"}
            onChange={(e) => handleUpdateModeChange(e.target.value)}
            className="inset-box min-h-[32px] w-full px-2.5 text-xs focus:outline-none"
          >
            {UPDATE_MODES.map((m) => (
              <option key={m.value} value={m.value}>
                {m.label}
              </option>
            ))}
          </select>
          <p className="text-[11px]" style={{ color: "var(--text-muted)" }}>
            Configures WindowsUpdate AU policy and service startup.
          </p>
        </div>
      </div>

      <SystemTweaksPanel section="optimize" isAdmin={isAdmin} onToast={onToast} />

      {showCreatePlan && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <form onSubmit={handleCreatePlan} className="surface-card w-full max-w-md space-y-4 p-5">
            <div className="flex items-center justify-between">
              <div className="text-sm font-semibold">Create Custom Power Plan</div>
              <button type="button" onClick={() => setShowCreatePlan(false)} className="cursor-pointer" aria-label="Close modal">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3 text-xs">
              <label className="block space-y-1">
                <span style={{ color: "var(--text-secondary)" }}>Plan Name</span>
                <input
                  required
                  type="text"
                  value={planName}
                  onChange={(e) => setPlanName(e.target.value)}
                  placeholder="e.g. Gaming Low Latency"
                  className="inset-box w-full px-3 py-2 focus:outline-none"
                />
              </label>
              <label className="block space-y-1">
                <span style={{ color: "var(--text-secondary)" }}>Base Power Scheme</span>
                <select
                  value={baseGuid}
                  onChange={(e) => setBaseGuid(e.target.value)}
                  className="inset-box w-full px-3 py-2 focus:outline-none"
                >
                  {(controls?.power_plans ?? []).map((p) => (
                    <option key={p.guid} value={p.guid}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setShowCreatePlan(false)} className="btn-secondary cursor-pointer rounded-lg px-3 py-1.5 text-xs">
                Cancel
              </button>
              <button type="submit" disabled={busy === "create"} className="btn-primary cursor-pointer rounded-lg px-3 py-1.5 text-xs font-medium">
                Create Plan
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
