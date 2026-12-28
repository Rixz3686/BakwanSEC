import { useEffect } from "react";
import { X } from "lucide-react";
import { StatusBadge } from "./StatusBadge";

export interface FindingDetail {
  title: string;
  status: string;
  category: string;
  whatFound: string;
  observedAt: string;
  whyItMatters: string;
  evidence: string;
  confidence: string;
  limitations: string;
  recommendation: string;
  onPreviewRemediation?: () => void;
}

interface DetailDrawerProps {
  finding: FindingDetail | null;
  onClose: () => void;
}

export function DetailDrawer({ finding, onClose }: DetailDrawerProps) {
  useEffect(() => {
    if (!finding) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [finding, onClose]);

  if (!finding) return null;

  return (
    <>
      <div
        className="fixed inset-0 z-40"
        style={{ background: "var(--overlay-bg)" }}
        onClick={onClose}
        aria-hidden="true"
      />
      <aside
        role="dialog"
        aria-modal="true"
        aria-labelledby="drawer-title"
        className="fixed right-0 top-0 z-50 flex h-full w-full max-w-lg flex-col shadow-2xl"
        style={{
          background: "var(--bg-surface)",
          borderLeft: "1px solid var(--border-strong)",
          color: "var(--text-primary)",
        }}
      >
        <div
          className="flex items-start justify-between gap-3 p-5"
          style={{ borderBottom: "1px solid var(--border-subtle)" }}
        >
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge status={finding.status} />
              <span
                className="rounded px-2 py-0.5 text-xs"
                style={{
                  background: "var(--bg-interactive)",
                  color: "var(--text-secondary)",
                }}
              >
                {finding.category}
              </span>
            </div>
            <h2 id="drawer-title" className="text-base font-semibold">
              {finding.title}
            </h2>
          </div>
          <button
            type="button"
            aria-label="Close detail drawer"
            onClick={onClose}
            className="btn-secondary flex min-h-[44px] min-w-[44px] cursor-pointer items-center justify-center rounded-lg"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-5 text-sm">
          <div>
            <div className="text-xs font-semibold uppercase tracking-wide" style={{ color: "var(--text-muted)" }}>
              What Was Found
            </div>
            <p className="mt-1" style={{ color: "var(--text-secondary)" }}>
              {finding.whatFound}
            </p>
            <div className="mt-1 font-mono text-xs" style={{ color: "var(--text-muted)" }}>
              Observed (UTC): {finding.observedAt}
            </div>
          </div>

          <div>
            <div className="text-xs font-semibold uppercase tracking-wide" style={{ color: "var(--text-muted)" }}>
              Why It Matters
            </div>
            <p className="mt-1" style={{ color: "var(--text-secondary)" }}>
              {finding.whyItMatters}
            </p>
          </div>

          <div>
            <div className="text-xs font-semibold uppercase tracking-wide" style={{ color: "var(--text-muted)" }}>
              Evidence & Data Source
            </div>
            <pre className="inset-box mt-1 overflow-x-auto whitespace-pre-wrap p-3 font-mono text-xs" style={{ color: "var(--text-primary)" }}>
              {finding.evidence}
            </pre>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="inset-box p-3">
              <div className="text-xs uppercase" style={{ color: "var(--text-muted)" }}>
                Confidence
              </div>
              <div className="mt-0.5 text-sm font-medium capitalize">{finding.confidence}</div>
            </div>
            <div className="inset-box p-3">
              <div className="text-xs uppercase" style={{ color: "var(--text-muted)" }}>
                Observation Limits
              </div>
              <div className="mt-0.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                {finding.limitations}
              </div>
            </div>
          </div>

          <div>
            <div className="text-xs font-semibold uppercase tracking-wide" style={{ color: "var(--text-muted)" }}>
              Recommendation
            </div>
            <p className="mt-1" style={{ color: "var(--text-secondary)" }}>
              {finding.recommendation}
            </p>
          </div>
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
            Close
          </button>
          {finding.onPreviewRemediation && (
            <button
              type="button"
              onClick={finding.onPreviewRemediation}
              className="btn-primary min-h-[44px] cursor-pointer rounded-lg px-4 text-sm"
            >
              Preview Remediation
            </button>
          )}
        </div>
      </aside>
    </>
  );
}
