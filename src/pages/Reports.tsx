import { useState } from "react";
import { exportSecurityReport } from "../lib/tauri";
import type { ExportResult, ReportFormat } from "../types/security";

export function Reports() {
  const [busy, setBusy] = useState<ReportFormat | null>(null);
  const [result, setResult] = useState<ExportResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleExport = async (format: ReportFormat) => {
    setBusy(format);
    setError(null);
    try {
      setResult(await exportSecurityReport(format));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="w-full space-y-4">
      <div className="surface-card p-5">
        <h2 className="text-sm font-semibold">Export Local Security Report</h2>
        <p className="mt-1 text-xs" style={{ color: "var(--text-muted)" }}>
          Generates a local snapshot of security posture checks, correlated incidents, and inventory counts. Zero network upload.
        </p>

        <div className="mt-4 flex flex-wrap gap-3">
          {(["json", "csv", "html"] as ReportFormat[]).map((fmt) => (
            <button
              key={fmt}
              type="button"
              disabled={busy !== null}
              onClick={() => handleExport(fmt)}
              className="btn-primary min-h-[44px] cursor-pointer rounded-lg px-4 text-xs uppercase disabled:cursor-not-allowed disabled:opacity-50"
            >
              {busy === fmt ? "Exporting..." : `Export ${fmt}`}
            </button>
          ))}
        </div>
      </div>

      {error && (
        <div className="rounded-lg p-3 text-xs" style={{ background: "var(--status-critical-bg)", color: "var(--status-critical-text)" }}>
          {error}
        </div>
      )}

      {result && (
        <div className="rounded-lg p-4 text-xs" style={{ background: "var(--status-secure-bg)", color: "var(--status-secure-text)" }}>
          <div className="font-semibold">Report exported ({result.bytes_written} bytes)</div>
          <div className="mt-1 break-all font-mono">{result.path}</div>
        </div>
      )}
    </div>
  );
}
