import { useEffect, useState } from "react";
import { X } from "lucide-react";

export interface RemediationPreview {
  title: string;
  targetResource: string;
  stateBefore: string;
  stateAfter: string;
  sideEffects: string;
  requiredPrivilege: string;
  rollbackPlan: string;
  onApprove: () => Promise<void>;
}

interface RemediationModalProps {
  preview: RemediationPreview | null;
  onClose: () => void;
}

export function RemediationModal({ preview, onClose }: RemediationModalProps) {
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!preview) return;
    setError(null);
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [preview, onClose]);

  if (!preview) return null;

  const handleApprove = async () => {
    setSubmitting(true);
    setError(null);
    try {
      await preview.onApprove();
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
      aria-labelledby="remediation-modal-title"
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-lg shadow-2xl"
        style={{
          background: "var(--bg-surface)",
          border: "1px solid var(--border-strong)",
          color: "var(--text-primary)",
          borderRadius: "var(--radius-card)",
        }}
      >
        <div
          className="flex items-start justify-between gap-3 p-5"
          style={{ borderBottom: "1px solid var(--border-subtle)" }}
        >
          <div>
            <h2 id="remediation-modal-title" className="text-base font-semibold">
              Remediation Approval Preview
            </h2>
            <p className="mt-0.5 text-xs" style={{ color: "var(--text-muted)" }}>
              Explicit user approval required before modifying Windows state.
            </p>
          </div>
          <button
            type="button"
            aria-label="Close remediation modal"
            onClick={onClose}
            className="btn-secondary flex min-h-[44px] min-w-[44px] cursor-pointer items-center justify-center rounded-lg"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="space-y-3 p-5 text-xs">
          <div>
            <div className="font-semibold" style={{ color: "var(--text-secondary)" }}>
              Action
            </div>
            <div className="mt-0.5 text-sm font-medium">{preview.title}</div>
            <div className="mt-1 font-mono" style={{ color: "var(--text-muted)" }}>
              {preview.targetResource}
            </div>
          </div>

          <div className="grid gap-2 sm:grid-cols-2">
            <div className="inset-box p-3">
              <div className="text-xs uppercase" style={{ color: "var(--text-muted)" }}>
                State Before
              </div>
              <div className="mt-1 font-mono">{preview.stateBefore}</div>
            </div>
            <div className="inset-box p-3">
              <div className="text-xs uppercase" style={{ color: "var(--accent-text)" }}>
                Expected After
              </div>
              <div className="mt-1 font-mono">{preview.stateAfter}</div>
            </div>
          </div>

          <div className="inset-box space-y-1.5 p-3">
            <div>
              <span className="font-semibold">Side Effects:</span>{" "}
              <span style={{ color: "var(--text-secondary)" }}>{preview.sideEffects}</span>
            </div>
            <div>
              <span className="font-semibold">Required Privilege:</span>{" "}
              <span style={{ color: "var(--text-secondary)" }}>{preview.requiredPrivilege}</span>
            </div>
            <div>
              <span className="font-semibold">Rollback Plan:</span>{" "}
              <span style={{ color: "var(--text-secondary)" }}>{preview.rollbackPlan}</span>
            </div>
          </div>

          {error && (
            <div
              className="rounded-lg p-3 text-xs"
              style={{
                background: "var(--status-critical-bg)",
                color: "var(--status-critical-text)",
              }}
            >
              {error}
            </div>
          )}
        </div>

        <div
          className="flex justify-end gap-2 p-4"
          style={{ borderTop: "1px solid var(--border-subtle)" }}
        >
          <button
            type="button"
            onClick={onClose}
            className="btn-secondary min-h-[44px] cursor-pointer rounded-lg px-4 text-sm"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={submitting}
            onClick={handleApprove}
            className="btn-primary min-h-[44px] cursor-pointer rounded-lg px-4 text-sm disabled:cursor-not-allowed disabled:opacity-50"
          >
            {submitting ? "Applying..." : "Approve & Apply"}
          </button>
        </div>
      </div>
    </div>
  );
}
