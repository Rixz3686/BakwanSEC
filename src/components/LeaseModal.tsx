import { useEffect, useState } from "react";
import { Clock, Cpu, X } from "lucide-react";
import { formatCapability } from "../lib/format";
import type { AppPermission, RevokeMode } from "../types/permission";

interface LeaseModalProps {
  permission: AppPermission;
  defaultMinutes: number;
  onClose: () => void;
  onConfirm: (mode: RevokeMode, minutes: number) => Promise<void>;
}

const TTL_PRESETS = [
  { label: "15m", value: 15 },
  { label: "30m", value: 30 },
  { label: "1h", value: 60 },
  { label: "2h", value: 120 },
];

export function LeaseModal({
  permission,
  defaultMinutes,
  onClose,
  onConfirm,
}: LeaseModalProps) {
  const [mode, setMode] = useState<RevokeMode>("ttl");
  const [minutes, setMinutes] = useState<number>(defaultMinutes);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (mode === "ttl" && (!Number.isFinite(minutes) || minutes < 1)) {
      setError("TTL minutes must be at least 1.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await onConfirm(mode, minutes);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ background: "var(--overlay-bg)" }}
      role="dialog"
      aria-modal="true"
      aria-labelledby="lease-modal-title"
      onClick={onClose}
    >
      <form
        onSubmit={handleSubmit}
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-md rounded-xl p-5 shadow-2xl"
        style={{
          background: "var(--bg-surface)",
          border: "1px solid var(--border-strong)",
          color: "var(--text-primary)",
        }}
      >
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 id="lease-modal-title" className="text-base font-semibold">
              Schedule Auto-Revoke
            </h2>
            <p className="mt-1 text-sm" style={{ color: "var(--text-muted)" }}>
              {permission.display_name} ({formatCapability(permission.capability)})
            </p>
          </div>
          <button
            type="button"
            aria-label="Close modal"
            onClick={onClose}
            className="btn-secondary flex min-h-[40px] min-w-[40px] cursor-pointer items-center justify-center rounded-lg"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="mt-4 space-y-3">
          <button
            type="button"
            onClick={() => setMode("ttl")}
            className="inset-box flex min-h-[44px] w-full cursor-pointer items-start gap-3 p-3 text-left"
            style={{
              borderColor: mode === "ttl" ? "var(--accent)" : "var(--border-subtle)",
            }}
          >
            <Clock
              className="mt-0.5 h-4 w-4 shrink-0"
              style={{ color: mode === "ttl" ? "var(--accent-text)" : "var(--text-muted)" }}
              aria-hidden="true"
            />
            <div>
              <div className="text-sm font-medium">Timer (TTL)</div>
              <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                Automatically sets permission to Deny after the selected duration.
              </div>
            </div>
          </button>

          {mode === "ttl" && (
            <div className="inset-box space-y-2 p-3">
              <div className="flex flex-wrap gap-2">
                {TTL_PRESETS.map((preset) => (
                  <button
                    key={preset.value}
                    type="button"
                    onClick={() => setMinutes(preset.value)}
                    className={`min-h-[40px] flex-1 cursor-pointer rounded-md px-2 font-mono text-xs font-medium ${
                      minutes === preset.value ? "btn-primary" : "btn-secondary"
                    }`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
              <div>
                <label htmlFor="ttl-minutes" className="block text-xs" style={{ color: "var(--text-muted)" }}>
                  Custom duration (minutes)
                </label>
                <input
                  id="ttl-minutes"
                  type="number"
                  min={1}
                  max={1440}
                  value={minutes}
                  onChange={(e) => setMinutes(Number(e.target.value))}
                  className="inset-box mt-1 min-h-[40px] w-full px-3 font-mono text-sm focus:outline-none"
                />
              </div>
            </div>
          )}

          <button
            type="button"
            onClick={() => setMode("on_exit")}
            className="inset-box flex min-h-[44px] w-full cursor-pointer items-start gap-3 p-3 text-left"
            style={{
              borderColor: mode === "on_exit" ? "var(--accent)" : "var(--border-subtle)",
            }}
          >
            <Cpu
              className="mt-0.5 h-4 w-4 shrink-0"
              style={{ color: mode === "on_exit" ? "var(--accent-text)" : "var(--text-muted)" }}
              aria-hidden="true"
            />
            <div>
              <div className="text-sm font-medium">On Process Exit</div>
              <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                Revokes only after all processes for this app close (multi-process safe).
              </div>
            </div>
          </button>
        </div>

        {error && (
          <p className="mt-3 rounded-md p-2 text-xs" style={{ background: "var(--status-critical-bg)", color: "var(--status-critical-text)" }}>
            {error}
          </p>
        )}

        <div className="mt-5 flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="btn-secondary min-h-[44px] cursor-pointer rounded-lg px-4 text-sm"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="btn-primary min-h-[44px] cursor-pointer rounded-lg px-4 text-sm disabled:cursor-not-allowed disabled:opacity-50"
          >
            {submitting ? "Starting..." : "Start Auto-Revoke"}
          </button>
        </div>
      </form>
    </div>
  );
}
