import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { RefreshCw } from "lucide-react";
import type { RemediationPreview } from "../components/RemediationModal";
import { formatGB } from "../lib/format";
import {
  autoDetectProjectCaches,
  getDeepCleanOverview,
  runDeepCleanTasks,
  scanProjectCaches,
} from "../lib/tauri";
import type {
  CleanTaskResult,
  DeepCleanOverview,
  DeepCleanProgressEvent,
  DeepCleanRunReport,
  DriveInfo,
  ProjectCacheEntry,
} from "../types/maintenance";

interface DeepCleanProps {
  isAdmin: boolean;
  onRequestRemediation: (preview: RemediationPreview) => void;
  onToast: (msg: string) => void;
}

function formatMB(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function sumFreeBytes(drives: DriveInfo[]): number {
  return drives.reduce((acc, d) => acc + d.free_bytes, 0);
}

const STORAGE_KEY = "deepClean.projectPaths";

export function DeepClean({ isAdmin, onRequestRemediation, onToast }: DeepCleanProps) {
  const [overview, setOverview] = useState<DeepCleanOverview | null>(null);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [initializedSelection, setInitializedSelection] = useState(false);

  const [projectPathsInput, setProjectPathsInput] = useState<string>(() => {
    try {
      return localStorage.getItem(STORAGE_KEY) ?? "";
    } catch {
      return "";
    }
  });
  const [detectStatus, setDetectStatus] = useState<string>("");
  const [detecting, setDetecting] = useState(false);
  const [detectedCaches, setDetectedCaches] = useState<ProjectCacheEntry[]>([]);
  const [selectedCaches, setSelectedCaches] = useState<string[]>([]);

  const [cleaning, setCleaning] = useState(false);
  const [progressState, setProgressState] = useState<{
    currentIndex: number;
    totalTasks: number;
    currentTaskId: string;
    phase: "running" | "completed";
    totalFreedBytes: number;
    results: CleanTaskResult[];
  } | null>(null);
  const [beforeDrives, setBeforeDrives] = useState<DriveInfo[] | null>(null);
  const [afterDrives, setAfterDrives] = useState<DriveInfo[] | null>(null);
  const [lastReport, setLastReport] = useState<DeepCleanRunReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const mountedRef = useRef(true);

  const load = useCallback(() => {
    setLoading(true);
    return getDeepCleanOverview(false)
      .then((data) => {
        setOverview(data);
        setError(null);
        if (!initializedSelection) {
          setSelectedIds(
            data.tasks.filter((t) => t.category === "Quick").map((t) => t.id),
          );
          setInitializedSelection(true);
        }
        return data;
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : String(err));
        return null;
      })
      .finally(() => setLoading(false));
  }, [initializedSelection]);

  useEffect(() => {
    mountedRef.current = true;
    let disposed = false;
    load();
    const unlistenPromise = listen<DeepCleanProgressEvent>("deep-clean-progress", (event) => {
      if (disposed || !event.payload) return;
      const ev = event.payload;
      setProgressState((prev) => {
        const nextResults = ev.completed_result
          ? [...(prev?.results ?? []), ev.completed_result]
          : (prev?.results ?? []);
        return {
          currentIndex: ev.current_index,
          totalTasks: ev.total_tasks,
          currentTaskId: ev.current_task_id,
          phase: ev.phase,
          totalFreedBytes: ev.total_freed_bytes,
          results: nextResults,
        };
      });
    });
    return () => {
      disposed = true;
      mountedRef.current = false;
      unlistenPromise.then((unlisten) => unlisten());
    };
  }, [load]);

  const handleProjectPathsChange = (val: string) => {
    setProjectPathsInput(val);
    try {
      localStorage.setItem(STORAGE_KEY, val);
    } catch {
      // ignore storage errors
    }
  };

  const toggleTask = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  };

  const toggleCache = (path: string) => {
    setSelectedCaches((prev) => {
      const removing = prev.includes(path);
      const next = removing ? prev.filter((x) => x !== path) : [...prev, path];
      if (!removing && !selectedIds.includes("dev_project_cache")) {
        setSelectedIds((ids) => (ids.includes("dev_project_cache") ? ids : [...ids, "dev_project_cache"]));
      }
      return next;
    });
  };

  const handleAutoDetect = async () => {
    setDetecting(true);
    setDetectStatus("Memindai cache project (multi-bahasa) di semua disk lokal...");
    try {
      const items = await autoDetectProjectCaches();
      setDetectedCaches(items);
      setSelectedCaches(items.map((i) => i.path));
      setDetectStatus(
        items.length > 0
          ? `Selesai: ditemukan ${items.length} folder cache project.`
          : "Tidak ditemukan folder cache project pada disk lokal.",
      );
    } catch (err) {
      setDetectStatus(err instanceof Error ? err.message : String(err));
    } finally {
      setDetecting(false);
    }
  };

  const handleManualScan = async () => {
    const roots = projectPathsInput
      .split(/[;\r\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (roots.length === 0) {
      onToast("Masukkan minimal 1 path folder project atau klik Auto-Detect.");
      return;
    }
    setDetecting(true);
    setDetectStatus("Memindai folder manual...");
    try {
      const items = await scanProjectCaches(roots);
      setDetectedCaches(items);
      setSelectedCaches(items.map((i) => i.path));
      setDetectStatus(`Selesai: ditemukan ${items.length} folder cache project.`);
    } catch (err) {
      setDetectStatus(err instanceof Error ? err.message : String(err));
    } finally {
      setDetecting(false);
    }
  };

  const cacheSummary = useMemo(() => {
    const totalBytes = detectedCaches.reduce((acc, i) => acc + i.size_bytes, 0);
    const selBytes = detectedCaches
      .filter((i) => selectedCaches.includes(i.path))
      .reduce((acc, i) => acc + i.size_bytes, 0);
    return `Ditemukan ${detectedCaches.length} folder (~${formatMB(totalBytes)}) | ${selectedCaches.length} dipilih (~${formatMB(selBytes)})`;
  }, [detectedCaches, selectedCaches]);

  const driveDeltaText = useMemo(() => {
    if (!beforeDrives || !afterDrives) return "";
    const beforeMap = new Map(beforeDrives.map((d) => [d.letter, d.free_bytes]));
    const parts: string[] = [];
    for (const d of afterDrives) {
      const prev = beforeMap.get(d.letter);
      if (prev === undefined) continue;
      const diff = d.free_bytes - prev;
      if (Math.abs(diff) >= 1024 * 1024) {
        parts.push(`${d.letter.replace("\\", "")} ${diff >= 0 ? "+" : ""}${formatGB(diff)}`);
      }
    }
    return parts.join(" | ");
  }, [beforeDrives, afterDrives]);

  const activeResults = useMemo(() => {
    if (cleaning && progressState) return progressState.results;
    return lastReport?.results ?? [];
  }, [cleaning, progressState, lastReport]);

  const liveLogText = useMemo(() => {
    if (activeResults.length === 0) {
      return cleaning && progressState
        ? `Menjalankan ${progressState.currentTaskId}...`
        : "";
    }
    const base = activeResults
      .flatMap((r) => [
        `[${r.status.toUpperCase()}] ${r.task_id}: ${r.detail} (${formatMB(r.freed_bytes)}, ${r.duration_ms}ms)`,
        ...r.logs,
      ])
      .join("\n");
    if (cleaning && progressState && progressState.phase === "running") {
      return `${base}\n[RUN] Memproses ${progressState.currentTaskId}...`;
    }
    return base;
  }, [activeResults, cleaning, progressState]);

  const executeCleaning = async (
    taskIds: string[],
    chosenCaches: string[],
    initialDrives: DriveInfo[],
  ) => {
    const totalCount =
      taskIds.filter((id) => id !== "dev_project_cache").length +
      (chosenCaches.length > 0 ? 1 : 0);
    setCleaning(true);
    setLastReport(null);
    setAfterDrives(null);
    setBeforeDrives(initialDrives);
    setProgressState({
      currentIndex: 0,
      totalTasks: totalCount,
      currentTaskId: taskIds[0] ?? "",
      phase: "running",
      totalFreedBytes: 0,
      results: [],
    });
    try {
      const report = await runDeepCleanTasks(taskIds, chosenCaches);
      if (!mountedRef.current) return;
      setLastReport(report);
      if (chosenCaches.length > 0) {
        const cleanedSet = new Set(chosenCaches);
        setSelectedCaches((prev) => prev.filter((p) => !cleanedSet.has(p)));
        setDetectedCaches((prev) => prev.filter((i) => !cleanedSet.has(i.path)));
      }
      const updated = await load();
      if (updated && mountedRef.current) setAfterDrives(updated.drives);
      onToast(`Pembersihan selesai: ${formatMB(report.total_freed_bytes)} dibebaskan.`);
    } catch (err) {
      if (mountedRef.current) {
        onToast(err instanceof Error ? err.message : String(err));
      }
    } finally {
      if (mountedRef.current) {
        setCleaning(false);
      }
    }
  };

  const standardTaskIds = useMemo(
    () => selectedIds.filter((id) => id !== "dev_project_cache"),
    [selectedIds],
  );
  const chosenProjectCaches = useMemo(
    () => (selectedIds.includes("dev_project_cache") ? selectedCaches : []),
    [selectedIds, selectedCaches],
  );
  const effectiveTotal = standardTaskIds.length + chosenProjectCaches.length;

  const handleStartCleaning = () => {
    if (effectiveTotal === 0 || !overview) return;
    const snapshotIds = [...standardTaskIds];
    const snapshotCaches = [...chosenProjectCaches];
    const needsAdmin = overview.tasks.some(
      (t) => snapshotIds.includes(t.id) && t.requires_admin,
    );
    const snapshotDrives = overview.drives;

    onRequestRemediation({
      title: `Start Cleaning (${effectiveTotal} item)`,
      targetResource: [...snapshotIds, ...snapshotCaches.slice(0, 5)].join(", "),
      stateBefore: `Total free disk: ${formatGB(sumFreeBytes(snapshotDrives))}`,
      stateAfter: "Membersihkan item & folder terpilih saja secara aman (file terkunci dilewati).",
      sideEffects:
        "Cache yang dihapus akan dibuat ulang saat dibutuhkan. Empty Recycle Bin, VSS, atau DISM bersifat permanen.",
      requiredPrivilege: needsAdmin
        ? isAdmin
          ? "Administrator (Aktif)"
          : "Administrator disarankan untuk task bertanda Deep/Admin"
        : "Standard User",
      rollbackPlan:
        "Cache temporary, browser, dan package manager otomatis rebuild. Hindari memilih VSS/DISM/Recycle Bin bila perlu retensi.",
      onApprove: async () => {
        void executeCleaning(snapshotIds, snapshotCaches, snapshotDrives);
      },
    });
  };

  const handleCleanSelectedCachesOnly = () => {
    if (selectedCaches.length === 0 || !overview) return;
    const snapshotCaches = [...selectedCaches];
    const snapshotDrives = overview.drives;

    onRequestRemediation({
      title: `Hapus ${snapshotCaches.length} Folder Cache Terpilih`,
      targetResource: snapshotCaches.slice(0, 5).join(", "),
      stateBefore: `Total free disk: ${formatGB(sumFreeBytes(snapshotDrives))}`,
      stateAfter: `Menghapus ${snapshotCaches.length} folder cache project yang dicentang saja.`,
      sideEffects: "Folder node_modules / target / build terpilih akan dihapus permanen (bisa di-install/build ulang).",
      requiredPrivilege: "Standard User",
      rollbackPlan: "Jalankan ulang package manager atau build tool project terkait.",
      onApprove: async () => {
        void executeCleaning([], snapshotCaches, snapshotDrives);
      },
    });
  };

  if (loading && !overview) {
    return (
      <div
        className="surface-card flex h-48 items-center justify-center p-6 text-xs"
        style={{ color: "var(--text-muted)" }}
      >
        Memuat Windows Deep Cache Cleaner...
      </div>
    );
  }

  if (error || !overview) {
    return (
      <div className="surface-card p-4 text-sm" style={{ color: "var(--status-critical-text)" }}>
        {error ?? "Gagal memuat Deep Clean overview."}
      </div>
    );
  }

  const showDevPathBox = selectedIds.includes("dev_project_cache");

  return (
    <div className="space-y-4">
      <header
        className="flex flex-wrap items-center justify-between gap-4 pb-4"
        style={{ borderBottom: "1px solid var(--border-subtle)" }}
      >
        <div>
          <h2 className="text-xl font-bold tracking-tight">Windows Deep Cache Cleaner</h2>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span
            className="rounded-full px-3 py-1.5 text-xs font-semibold"
            style={{
              background: "var(--bg-surface)",
              border: isAdmin
                ? "1px solid rgba(34, 197, 94, 0.45)"
                : "1px solid rgba(245, 158, 11, 0.45)",
              color: isAdmin ? "#86efac" : "#fde68a",
            }}
          >
            {isAdmin ? "Admin: Aktif" : "Admin: Tidak Aktif"}
          </span>
          {overview.drives.map((d) => (
            <span
              key={d.letter}
              title={`${d.label ? `${d.label} - ` : ""}${formatGB(d.free_bytes)} / ${formatGB(d.total_bytes)}`}
              className="rounded-full px-3 py-1.5 text-xs font-semibold"
              style={{
                background: "var(--bg-surface)",
                border: "1px solid var(--border-subtle)",
                color: "var(--text-primary)",
              }}
            >
              {d.letter.replace("\\", "")} {formatGB(d.free_bytes)} bebas
            </span>
          ))}
        </div>
      </header>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={cleaning}
            onClick={() =>
              setSelectedIds(overview.tasks.filter((t) => t.category === "Quick").map((t) => t.id))
            }
            className="btn-secondary min-h-[40px] cursor-pointer rounded-lg px-3.5 text-xs font-semibold"
          >
            Quick Clean
          </button>
          <button
            type="button"
            disabled={cleaning}
            onClick={() =>
              setSelectedIds(overview.tasks.filter((t) => t.category === "Dev").map((t) => t.id))
            }
            className="btn-secondary min-h-[40px] cursor-pointer rounded-lg px-3.5 text-xs font-semibold"
          >
            Dev Cache
          </button>
          <button
            type="button"
            disabled={cleaning}
            onClick={() =>
              setSelectedIds(overview.tasks.filter((t) => t.category !== "Dev").map((t) => t.id))
            }
            className="btn-secondary min-h-[40px] cursor-pointer rounded-lg px-3.5 text-xs font-semibold"
          >
            All (No Dev)
          </button>
          <button
            type="button"
            disabled={cleaning}
            onClick={() => setSelectedIds(overview.tasks.map((t) => t.id))}
            className="btn-secondary min-h-[40px] cursor-pointer rounded-lg px-3.5 text-xs font-semibold"
          >
            Select All
          </button>
          <button
            type="button"
            disabled={cleaning}
            onClick={() => {
              setSelectedIds([]);
              setSelectedCaches([]);
            }}
            className="btn-secondary min-h-[40px] cursor-pointer rounded-lg px-3.5 text-xs font-semibold"
          >
            Clear Selection
          </button>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={cleaning}
            onClick={load}
            className="btn-secondary flex min-h-[40px] cursor-pointer items-center gap-1.5 rounded-lg px-3.5 text-xs font-semibold"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>
          <button
            type="button"
            disabled={effectiveTotal === 0 || cleaning}
            onClick={handleStartCleaning}
            className="btn-primary min-h-[40px] cursor-pointer px-4 text-xs disabled:cursor-not-allowed disabled:opacity-55"
          >
            {cleaning
              ? "Cleaning..."
              : effectiveTotal > 0
                ? `Start Cleaning (${effectiveTotal})`
                : "Start Cleaning"}
          </button>
        </div>
      </div>

      {showDevPathBox && (
        <section
          className="surface-card space-y-3 p-4"
          style={{ borderColor: "rgba(168, 85, 247, 0.4)" }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="projectPathsInput" className="text-xs font-semibold">
              Folder Project untuk Pembersihan Cache (Node, Flutter, Rust, Python, Gradle/Maven, .NET, PHP, CMake)
            </label>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={detecting || cleaning}
                onClick={handleManualScan}
                className="btn-secondary min-h-[34px] cursor-pointer rounded-md px-3 text-xs font-semibold disabled:opacity-55"
              >
                Scan Manual
              </button>
              <button
                type="button"
                disabled={detecting || cleaning}
                onClick={handleAutoDetect}
                className="min-h-[34px] cursor-pointer rounded-md px-3 text-xs font-semibold disabled:opacity-55"
                style={{
                  background: "rgba(168, 85, 247, 0.16)",
                  border: "1px solid rgba(168, 85, 247, 0.45)",
                  color: "#d8b4fe",
                }}
              >
                {detecting ? "Scanning..." : "Auto-Detect"}
              </button>
            </div>
          </div>

          <input
            id="projectPathsInput"
            type="text"
            disabled={cleaning}
            value={projectPathsInput}
            onChange={(e) => handleProjectPathsChange(e.target.value)}
            placeholder="Contoh: D:\Projects; C:\Users\Nama\source"
            className="inset-box w-full px-3 py-2.5 font-mono text-xs outline-none"
          />

          <p className="text-xs" style={{ color: "var(--text-muted)" }}>
            Klik <b>Auto-Detect</b> untuk memindai cache/build per-project di semua disk lokal (maks. kedalaman 4, melewati Windows/AppData/Program Files), atau masukkan path manual dipisah titik koma (<code>;</code>).
          </p>

          {detectStatus && (
            <div className="text-xs" style={{ color: "#d8b4fe" }}>
              {detectStatus}
            </div>
          )}

          {detectedCaches.length > 0 && (
            <div className="space-y-2 pt-1">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs" style={{ color: "var(--text-muted)" }}>
                <span>{cacheSummary}</span>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={cleaning}
                    onClick={() => setSelectedCaches(detectedCaches.map((i) => i.path))}
                    className="btn-secondary cursor-pointer rounded px-2.5 py-1 text-xs"
                  >
                    Pilih Semua
                  </button>
                  <button
                    type="button"
                    disabled={cleaning}
                    onClick={() => setSelectedCaches([])}
                    className="btn-secondary cursor-pointer rounded px-2.5 py-1 text-xs"
                  >
                    Kosongkan
                  </button>
                  <button
                    type="button"
                    disabled={cleaning || selectedCaches.length === 0}
                    onClick={handleCleanSelectedCachesOnly}
                    className="btn-primary cursor-pointer rounded px-2.5 py-1 text-xs disabled:cursor-not-allowed disabled:opacity-55"
                  >
                    Hapus Terpilih ({selectedCaches.length})
                  </button>
                </div>
              </div>
              <div className="flex max-h-52 flex-col gap-1.5 overflow-y-auto pr-1">
                {detectedCaches.map((item) => (
                  <label
                    key={item.path}
                    title={item.path}
                    className="inset-box flex cursor-pointer items-center gap-2.5 px-3 py-2 text-xs"
                  >
                    <input
                      type="checkbox"
                      disabled={cleaning}
                      checked={selectedCaches.includes(item.path)}
                      onChange={() => toggleCache(item.path)}
                      className="h-4 w-4 shrink-0 cursor-pointer accent-purple-500"
                    />
                    <span
                      className="shrink-0 rounded px-1.5 py-0.5 text-xs font-bold uppercase"
                      style={{ background: "rgba(59, 130, 246, 0.16)", color: "#93c5fd" }}
                    >
                      {item.cache_type}
                    </span>
                    <span className="min-w-0 flex-1 truncate font-mono text-xs">
                      {item.path}
                    </span>
                    <span
                      className="shrink-0 rounded-full px-2 py-0.5 font-mono text-xs font-semibold"
                      style={{ background: "rgba(168, 85, 247, 0.14)", color: "#d8b4fe" }}
                    >
                      {formatMB(item.size_bytes)}
                    </span>
                  </label>
                ))}
              </div>
            </div>
          )}
        </section>
      )}

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        {overview.tasks.map((task) => {
          const checked = selectedIds.includes(task.id);
          const tagStyle =
            task.category === "Dev"
              ? { background: "rgba(168, 85, 247, 0.16)", color: "#d8b4fe" }
              : task.category === "Deep"
                ? { background: "rgba(245, 158, 11, 0.16)", color: "#fde68a" }
                : { background: "rgba(59, 130, 246, 0.16)", color: "#93c5fd" };

          return (
            <label
              key={task.id}
              className="surface-card flex cursor-pointer items-start gap-3 p-3.5 transition-colors"
              style={{
                borderColor: checked ? "var(--accent)" : "var(--border-subtle)",
              }}
            >
              <input
                type="checkbox"
                disabled={cleaning}
                checked={checked}
                onChange={() => toggleTask(task.id)}
                className="mt-0.5 h-4 w-4 shrink-0 cursor-pointer accent-blue-500"
              />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2 text-sm font-semibold">
                  <span>{task.name}</span>
                  <span
                    className="rounded px-1.5 py-0.5 text-xs font-bold uppercase"
                    style={tagStyle}
                  >
                    {task.category}
                  </span>
                </div>
                <p className="mt-1 text-xs leading-relaxed" style={{ color: "var(--text-muted)" }}>
                  {task.description}
                </p>
              </div>
            </label>
          );
        })}
      </div>

      {(cleaning || lastReport) && (
        <section className="surface-card space-y-3.5 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-base font-semibold">
              {cleaning ? "Membersihkan Cache..." : "Hasil Pembersihan"}
            </h3>
            <span className="text-xs font-medium" style={{ color: "var(--text-muted)" }}>
              {cleaning && progressState
                ? `${progressState.results.length}/${progressState.totalTasks} (${progressState.totalTasks > 0 ? Math.round((progressState.results.length / progressState.totalTasks) * 100) : 0}%) | ${progressState.currentTaskId}`
                : `Selesai (${lastReport?.results.length ?? 0} komponen)`}
            </span>
          </div>

          <div
            className="h-2.5 w-full overflow-hidden rounded-full"
            style={{ background: "var(--bg-inset)", border: "1px solid var(--border-subtle)" }}
          >
            <div
              className="h-full transition-all duration-200"
              style={{
                width: `${
                  cleaning && progressState && progressState.totalTasks > 0
                    ? Math.max(4, Math.round((progressState.results.length / progressState.totalTasks) * 100))
                    : 100
                }%`,
                background: "var(--accent)",
              }}
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="inset-box p-3">
              <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                Free Before (All Disks)
              </div>
              <div className="mt-0.5 text-lg font-bold">
                {beforeDrives ? formatGB(sumFreeBytes(beforeDrives)) : "-"}
              </div>
            </div>
            <div className="inset-box p-3">
              <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                Free After (All Disks)
              </div>
              <div className="mt-0.5 text-lg font-bold">
                {afterDrives ? formatGB(sumFreeBytes(afterDrives)) : cleaning ? "Menghitung..." : "-"}
              </div>
            </div>
            <div className="inset-box p-3">
              <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                Space Reclaimed
              </div>
              <div className="mt-0.5 text-lg font-bold" style={{ color: "#22c55e" }}>
                {formatMB(
                  cleaning && progressState
                    ? progressState.totalFreedBytes
                    : (lastReport?.total_freed_bytes ?? 0),
                )}
              </div>
              {driveDeltaText && (
                <div className="mt-1 font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                  {driveDeltaText}
                </div>
              )}
            </div>
          </div>

          <pre
            className="max-h-60 overflow-y-auto whitespace-pre-wrap break-words p-3 font-mono text-xs leading-relaxed"
            style={{
              background: "var(--bg-inset)",
              border: "1px solid var(--border-subtle)",
              color: "var(--text-secondary)",
            }}
          >
            {liveLogText}
          </pre>

          <ul className="space-y-2">
            {activeResults.map((r) => {
              const badgeStyle =
                r.status === "ok"
                  ? { background: "rgba(34, 197, 94, 0.15)", color: "#86efac" }
                  : r.status === "warn"
                    ? { background: "rgba(245, 158, 11, 0.15)", color: "#fde68a" }
                    : { background: "rgba(239, 68, 68, 0.15)", color: "#fca5a5" };
              return (
                <li
                  key={r.task_id}
                  className="inset-box flex flex-wrap items-center justify-between gap-3 px-3 py-2 text-xs"
                >
                  <div>
                    <span className="font-semibold">{r.task_id}</span>
                    <span className="ml-2 text-xs" style={{ color: "var(--text-muted)" }}>
                      {r.detail}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                      {formatMB(r.freed_bytes)}
                    </span>
                    <span
                      className="rounded px-2 py-0.5 text-xs font-bold uppercase"
                      style={badgeStyle}
                    >
                      {r.status}
                    </span>
                  </div>
                </li>
              );
            })}
          </ul>
        </section>
      )}
    </div>
  );
}
