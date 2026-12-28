import { useEffect, useState } from "react";
import { Database, ExternalLink, ShieldCheck, User } from "lucide-react";
import { getAutoStartup, setAutoStartup } from "../lib/tauri";
import type { AppSettings } from "../types/permission";

interface SettingsProps {
  settings: AppSettings | null;
  loading: boolean;
  error: string | null;
  onSave: (next: AppSettings) => Promise<void>;
}

const TTL_PRESETS = [15, 30, 60, 120];

export function Settings({ settings, loading, error, onSave }: SettingsProps) {
  const [form, setForm] = useState<AppSettings>({
    default_ttl_minutes: 30,
    notify_on_new_grant: true,
    ignore_unmounted_drives: true,
    orphan_scan_interval_hours: 24,
  });
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [autoStartup, setAutoStartupState] = useState(false);
  const [startupBusy, setStartupBusy] = useState(false);

  useEffect(() => {
    if (settings) setForm(settings);
  }, [settings]);

  useEffect(() => {
    getAutoStartup()
      .then(setAutoStartupState)
      .catch(() => {});
  }, []);

  const handleToggleAutoStartup = async () => {
    setStartupBusy(true);
    setSaveError(null);
    try {
      const next = await setAutoStartup(!autoStartup);
      setAutoStartupState(next);
      setStatusMsg(next ? "Auto startup on boot enabled." : "Auto startup on boot disabled.");
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : String(err));
    } finally {
      setStartupBusy(false);
    }
  };

  const isDirty =
    settings !== null &&
    (form.default_ttl_minutes !== settings.default_ttl_minutes ||
      form.notify_on_new_grant !== settings.notify_on_new_grant ||
      form.ignore_unmounted_drives !== settings.ignore_unmounted_drives ||
      form.orphan_scan_interval_hours !== settings.orphan_scan_interval_hours);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setStatusMsg(null);
    setSaveError(null);
    try {
      await onSave(form);
      setStatusMsg("Settings saved.");
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  if (loading) {
    return (
      <div
        className="surface-card flex h-64 items-center justify-center p-6 text-xs"
        style={{ color: "var(--text-muted)" }}
      >
        Loading settings...
      </div>
    );
  }

  if (error) {
    return (
      <div className="surface-card p-4 text-sm" style={{ color: "var(--status-critical-text)" }}>
        {error}
      </div>
    );
  }

  return (
    <form onSubmit={handleSubmit} className="grid items-stretch gap-4 lg:grid-cols-12">
      <section className="surface-card flex h-full flex-col justify-between p-5 lg:col-span-7">
        <div className="space-y-5">
          <div className="space-y-4">
          <div>
            <h2 className="text-sm font-semibold">Auto-Revoke & Alerts</h2>
            <p className="text-xs" style={{ color: "var(--text-muted)" }}>
              Default timer duration and native notification behavior.
            </p>
          </div>

          <div className="space-y-2">
            <label htmlFor="default-ttl" className="block text-sm">
              Default Auto-Revoke TTL (minutes)
            </label>
            <div className="flex flex-wrap gap-2">
              {TTL_PRESETS.map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => setForm({ ...form, default_ttl_minutes: m })}
                  className={`min-h-[40px] cursor-pointer px-3 font-mono text-xs font-medium ${
                    form.default_ttl_minutes === m ? "btn-primary" : "btn-secondary"
                  }`}
                >
                  {m}m
                </button>
              ))}
            </div>
            <input
              id="default-ttl"
              type="number"
              min={1}
              max={1440}
              value={form.default_ttl_minutes}
              onChange={(e) =>
                setForm({ ...form, default_ttl_minutes: Number(e.target.value) })
              }
              className="inset-box min-h-[40px] w-full px-3 font-mono text-sm focus:outline-none"
            />
          </div>

          <div className="inset-box flex min-h-[44px] items-center justify-between gap-4 p-3">
            <div>
              <div className="text-sm">Notify on untrusted permission grant</div>
              <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                Show a Windows notification when a non-trusted app gets Allow access.
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={form.notify_on_new_grant}
              aria-label="Notify on untrusted permission grant"
              onClick={() =>
                setForm({ ...form, notify_on_new_grant: !form.notify_on_new_grant })
              }
              className="relative inline-flex h-7 w-12 shrink-0 cursor-pointer items-center rounded-full transition-colors"
              style={{
                background: form.notify_on_new_grant ? "var(--accent)" : "var(--border-strong)",
              }}
            >
              <span
                className={`inline-block h-5 w-5 transform rounded-full bg-white transition-transform ${
                  form.notify_on_new_grant ? "translate-x-6" : "translate-x-1"
                }`}
              />
            </button>
          </div>
          </div>

          <div
            className="space-y-4 border-t pt-5"
            style={{ borderColor: "var(--border-subtle)" }}
          >
          <div>
            <h2 className="text-sm font-semibold">Orphan Detection</h2>
            <p className="text-xs" style={{ color: "var(--text-muted)" }}>
              Safety rules for portable apps and background scan cadence.
            </p>
          </div>

          <div>
            <label htmlFor="orphan-interval" className="block text-sm">
              Orphan Scan Interval (hours)
            </label>
            <input
              id="orphan-interval"
              type="number"
              min={1}
              max={168}
              value={form.orphan_scan_interval_hours}
              onChange={(e) =>
                setForm({ ...form, orphan_scan_interval_hours: Number(e.target.value) })
              }
              className="inset-box mt-1 min-h-[40px] w-full px-3 font-mono text-sm focus:outline-none"
            />
          </div>

          <div className="inset-box flex min-h-[44px] items-center justify-between gap-4 p-3">
            <div>
              <div className="text-sm">Ignore unmounted drives</div>
              <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                Skip orphan flagging when the executable drive letter is disconnected.
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={form.ignore_unmounted_drives}
              aria-label="Ignore unmounted drives"
              onClick={() =>
                setForm({ ...form, ignore_unmounted_drives: !form.ignore_unmounted_drives })
              }
              className="relative inline-flex h-7 w-12 shrink-0 cursor-pointer items-center rounded-full transition-colors"
              style={{
                background: form.ignore_unmounted_drives ? "var(--accent)" : "var(--border-strong)",
              }}
            >
              <span
                className={`inline-block h-5 w-5 transform rounded-full bg-white transition-transform ${
                  form.ignore_unmounted_drives ? "translate-x-6" : "translate-x-1"
                }`}
              />
            </button>
          </div>
          </div>

          <div
            className="space-y-4 border-t pt-5"
            style={{ borderColor: "var(--border-subtle)" }}
          >
            <div>
              <h2 className="text-sm font-semibold">System & Startup</h2>
              <p className="text-xs" style={{ color: "var(--text-muted)" }}>
                Automatic launch behavior when signing in to Windows.
              </p>
            </div>

            <div className="inset-box flex min-h-[44px] items-center justify-between gap-4 p-3">
              <div>
                <div className="text-sm">Launch BakwanSEC on Windows startup</div>
                <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                  Registers HKCU Run entry so background protection starts on boot.
                </div>
              </div>
              <button
                type="button"
                role="switch"
                disabled={startupBusy}
                aria-checked={autoStartup}
                aria-label="Launch BakwanSEC on Windows startup"
                onClick={handleToggleAutoStartup}
                className="relative inline-flex h-7 w-12 shrink-0 cursor-pointer items-center rounded-full transition-colors disabled:opacity-50"
                style={{
                  background: autoStartup ? "var(--accent)" : "var(--border-strong)",
                }}
              >
                <span
                  className={`inline-block h-5 w-5 transform rounded-full bg-white transition-transform ${
                    autoStartup ? "translate-x-6" : "translate-x-1"
                  }`}
                />
              </button>
            </div>
          </div>
        </div>

        <div
          className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t pt-4"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          <div className="flex items-center gap-3">
            <button
              type="submit"
              disabled={saving}
              className="btn-primary min-h-[40px] cursor-pointer px-5 text-sm disabled:cursor-not-allowed disabled:opacity-50"
            >
              {saving ? "Saving..." : "Save Settings"}
            </button>
            {isDirty && (
              <span className="text-xs" style={{ color: "var(--status-warning-text)" }}>
                Unsaved changes
              </span>
            )}
          </div>
          {saveError && (
            <span className="text-xs" style={{ color: "var(--status-critical-text)" }}>
              {saveError}
            </span>
          )}
          {statusMsg && (
            <span className="text-xs" style={{ color: "var(--status-secure-text)" }}>
              {statusMsg}
            </span>
          )}
        </div>
      </section>

      <div className="flex h-full flex-col gap-4 lg:col-span-5">
        <section className="surface-card space-y-4 p-5">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <img
                src="/logo.png"
                alt="BakwanSEC logo"
                width={36}
                height={36}
                className="h-9 w-9 shrink-0 rounded-md object-contain"
              />
              <div>
                <h2 className="text-sm font-bold">
                  Bakwan<span style={{ color: "var(--accent-text)" }}>SEC</span>
                </h2>
                <p className="text-xs" style={{ color: "var(--text-muted)" }}>
                  Windows Security & Privacy Suite
                </p>
              </div>
            </div>
            <span
              className="px-2.5 py-1 font-mono text-xs font-semibold"
              style={{
                background: "var(--accent-soft)",
                color: "var(--accent-text)",
                border: "1px solid rgba(69, 137, 255, 0.35)",
                borderRadius: "var(--radius-badge)",
              }}
            >
              v1.0.0
            </span>
          </div>

          <div className="space-y-2.5">
            <div className="inset-box flex items-start gap-3 p-3">
              <Database
                className="mt-0.5 h-4 w-4 shrink-0"
                style={{ color: "var(--teal)" }}
                aria-hidden="true"
              />
              <div>
                <div className="text-xs font-semibold">Local-First Architecture</div>
                <p className="mt-0.5 text-xs" style={{ color: "var(--text-muted)" }}>
                  All posture checks, ConsentStore leases, audit logs, and debloat backups stay in local SQLite on this device.
                </p>
              </div>
            </div>

            <div className="inset-box flex items-start gap-3 p-3">
              <ShieldCheck
                className="mt-0.5 h-4 w-4 shrink-0"
                style={{ color: "var(--status-secure-text)" }}
                aria-hidden="true"
              />
              <div>
                <div className="text-xs font-semibold">Zero Telemetry</div>
                <p className="mt-0.5 text-xs" style={{ color: "var(--text-muted)" }}>
                  No analytics, no background cloud sync, and no external IP lookups. Network Monitor uses an offline CIDR map.
                </p>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2.5 text-xs">
            <div className="inset-box p-2.5">
              <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                Version
              </div>
              <div className="mt-0.5 font-mono font-semibold">1.0.0</div>
            </div>
            <div className="inset-box p-2.5">
              <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                Engine
              </div>
              <div className="mt-0.5 font-mono font-semibold">Tauri v2 + Rust</div>
            </div>
            <div className="inset-box p-2.5">
              <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                Storage
              </div>
              <div className="mt-0.5 font-mono font-semibold">Local SQLite</div>
            </div>
            <div className="inset-box p-2.5">
              <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                Privacy
              </div>
              <div className="mt-0.5 font-mono font-semibold">Zero Cloud Upload</div>
            </div>
          </div>
        </section>

        <section className="surface-card flex-1 space-y-3.5 p-5">
          <div className="flex items-center gap-2">
            <User className="h-4 w-4" style={{ color: "var(--accent-text)" }} aria-hidden="true" />
            <div>
              <h2 className="text-sm font-semibold">Developer</h2>
              <p className="text-xs" style={{ color: "var(--text-muted)" }}>
                Author and source repository.
              </p>
            </div>
          </div>

          <div className="inset-box flex items-center justify-between gap-3 p-3.5">
            <div>
              <div className="text-sm font-semibold">
                Rixz3686{" "}
                <span className="font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                  (rixz005)
                </span>
              </div>
              <div className="mt-0.5 font-mono text-xs" style={{ color: "var(--text-muted)" }}>
                github.com/Rixz3686
              </div>
            </div>
            <a
              href="https://github.com/Rixz3686"
              target="_blank"
              rel="noopener noreferrer"
              className="btn-secondary inline-flex min-h-[36px] items-center gap-1.5 px-3 text-xs font-medium"
            >
              <span>GitHub</span>
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
          </div>

          <div className="inset-box flex items-center justify-between gap-3 px-3.5 py-2.5 text-xs">
            <span style={{ color: "var(--text-muted)" }}>Distribution</span>
            <span className="font-mono font-medium">Local Desktop App (Windows)</span>
          </div>
        </section>
      </div>
    </form>
  );
}
