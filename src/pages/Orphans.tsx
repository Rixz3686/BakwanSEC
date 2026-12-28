import { useMemo, useState } from "react";
import { CheckCircle2, Trash2 } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { formatCapability } from "../lib/format";
import type { AppPermission } from "../types/permission";

interface OrphansProps {
  permissions: AppPermission[];
  loading: boolean;
  error: string | null;
  onCleanOrphan: (id: number) => Promise<void>;
}

export function Orphans({ permissions, loading, error, onCleanOrphan }: OrphansProps) {
  const [busyId, setBusyId] = useState<number | null>(null);
  const [cleaningAll, setCleaningAll] = useState(false);
  const [confirmAll, setConfirmAll] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const orphans = useMemo(
    () => permissions.filter((p) => p.current_status === "orphaned"),
    [permissions],
  );

  const handleClean = async (id: number) => {
    setBusyId(id);
    setActionError(null);
    try {
      await onCleanOrphan(id);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleCleanAll = async () => {
    setCleaningAll(true);
    setActionError(null);
    try {
      for (const item of orphans) {
        await onCleanOrphan(item.id);
      }
      setConfirmAll(false);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setCleaningAll(false);
    }
  };

  if (loading) {
    return <div className="h-48 animate-pulse rounded-xl surface-card" />;
  }

  if (error) {
    return (
      <div className="surface-card p-4 text-sm" style={{ color: "var(--status-critical-text)" }}>
        {error}
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <div className="surface-card flex shrink-0 flex-wrap items-center justify-between gap-3 p-4">
        <div>
          <h2 className="text-sm font-semibold">
            Orphaned ConsentStore Entries ({orphans.length})
          </h2>
          <p className="mt-0.5 text-xs" style={{ color: "var(--text-muted)" }}>
            Registry keys left behind after uninstalling apps or deleting executables.
          </p>
        </div>

        {orphans.length > 0 && !confirmAll && (
          <button
            type="button"
            onClick={() => setConfirmAll(true)}
            className="btn-primary min-h-[40px] cursor-pointer rounded-lg px-4 text-xs"
          >
            Clean All ({orphans.length})
          </button>
        )}

        {orphans.length > 0 && confirmAll && (
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={cleaningAll}
              onClick={() => setConfirmAll(false)}
              className="btn-secondary min-h-[40px] cursor-pointer rounded-lg px-3 text-xs"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={cleaningAll}
              onClick={handleCleanAll}
              className="btn-primary min-h-[40px] cursor-pointer rounded-lg px-4 text-xs disabled:cursor-not-allowed disabled:opacity-50"
            >
              {cleaningAll ? "Deleting..." : "Confirm Delete All"}
            </button>
          </div>
        )}
      </div>

      {actionError && (
        <div className="rounded-lg p-3 text-xs" style={{ background: "var(--status-critical-bg)", color: "var(--status-critical-text)" }}>
          {actionError}
        </div>
      )}

      {orphans.length === 0 ? (
        <div className="surface-card flex flex-1 flex-col items-center justify-center p-8 text-center">
          <CheckCircle2 className="h-8 w-8" style={{ color: "var(--status-secure-text)" }} aria-hidden="true" />
          <p className="mt-2 text-sm font-medium">No orphaned permissions found</p>
          <p className="mt-1 text-xs" style={{ color: "var(--text-muted)" }}>
            All ConsentStore entries point to installed apps or unmounted drives.
          </p>
        </div>
      ) : (
        <div className="surface-card min-h-0 flex-1 divide-y overflow-y-auto" style={{ borderColor: "var(--border-subtle)" }}>
          {orphans.map((item) => (
            <div
              key={item.id}
              className="flex flex-col justify-between gap-3 p-4 sm:flex-row sm:items-center"
            >
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{item.display_name}</span>
                  <StatusBadge status="orphaned" />
                  <span
                    className="rounded px-1.5 py-0.5 text-xs uppercase"
                    style={{ background: "var(--bg-interactive)", color: "var(--text-muted)" }}
                  >
                    {formatCapability(item.capability)} | {item.app_type} | {item.registry_hive}
                  </span>
                </div>
                <div className="truncate font-mono text-xs" style={{ color: "var(--text-secondary)" }}>
                  {item.app_identifier}
                </div>
                <div className="truncate font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                  Key: {item.registry_key_name}
                </div>
              </div>
              <button
                type="button"
                disabled={busyId === item.id || cleaningAll}
                onClick={() => handleClean(item.id)}
                className="btn-secondary inline-flex min-h-[40px] shrink-0 cursor-pointer items-center gap-1.5 rounded-lg px-4 text-xs font-medium disabled:cursor-not-allowed disabled:opacity-50"
                style={{ color: "var(--status-critical-text)" }}
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{busyId === item.id ? "Cleaning..." : "Clean"}</span>
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
