import type { AuditAction } from "../types/permission";

const CAPABILITY_LABELS: Record<string, string> = {
  webcam: "Camera",
  microphone: "Microphone",
  location: "Location",
  broadFileSystemAccess: "File System",
  userAccountInformation: "Account Info",
  contacts: "Contacts",
  appointments: "Calendar",
  phoneCallHistory: "Call History",
  email: "Email",
  userDataTasks: "Tasks",
  userNotificationListener: "Notifications",
  radios: "Radios",
  bluetoothSync: "Bluetooth",
  documentsLibrary: "Documents",
  picturesLibrary: "Pictures",
  videosLibrary: "Videos",
  musicLibrary: "Music",
  downloadsFolder: "Downloads",
  appDiagnostics: "App Diagnostics",
  graphicsCaptureProgrammatic: "Screen Capture",
  graphicsCaptureWithoutBorder: "Borderless Capture",
};

export function formatCapability(raw: string): string {
  if (CAPABILITY_LABELS[raw]) return CAPABILITY_LABELS[raw];
  return raw
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

const AUDIT_ACTION_META: Record<AuditAction, { label: string; tone: string }> = {
  grant_detected: {
    label: "Grant Detected",
    tone: "border-cyan-700/80 bg-cyan-950/60 text-cyan-300",
  },
  auto_revoked_ttl: {
    label: "Auto-Revoked (TTL)",
    tone: "border-violet-700/80 bg-violet-950/60 text-violet-300",
  },
  auto_revoked_exit: {
    label: "Auto-Revoked (Exit)",
    tone: "border-violet-700/80 bg-violet-950/60 text-violet-300",
  },
  manual_revoked: {
    label: "Revoked",
    tone: "border-rose-700/80 bg-rose-950/60 text-rose-300",
  },
  orphan_detected: {
    label: "Orphan Detected",
    tone: "border-amber-700/80 bg-amber-950/60 text-amber-300",
  },
  orphan_cleaned: {
    label: "Orphan Cleaned",
    tone: "border-emerald-700/80 bg-emerald-950/60 text-emerald-300",
  },
  trusted_updated: {
    label: "Trust Updated",
    tone: "border-slate-600 bg-slate-800/80 text-slate-200",
  },
  deep_clean_run: {
    label: "Deep Clean",
    tone: "border-emerald-700/80 bg-emerald-950/60 text-emerald-300",
  },
  debloat_applied: {
    label: "Debloat Applied",
    tone: "border-amber-700/80 bg-amber-950/60 text-amber-300",
  },
  debloat_reverted: {
    label: "Debloat Reverted",
    tone: "border-sky-700/80 bg-sky-950/60 text-sky-300",
  },
  memory_cleaned: {
    label: "Memory Cleaned",
    tone: "border-emerald-700/80 bg-emerald-950/60 text-emerald-300",
  },
};

export function formatAuditAction(action: AuditAction): { label: string; tone: string } {
  return AUDIT_ACTION_META[action];
}

export function formatTimeRemaining(expiresAt: string): string {
  const diffMs = new Date(expiresAt).getTime() - Date.now();
  if (Number.isNaN(diffMs)) return "Invalid date";
  if (diffMs <= 0) return "Expiring";
  const totalMins = Math.floor(diffMs / 60000);
  if (totalMins < 1) return "<1m left";
  if (totalMins < 60) return `${totalMins}m left`;
  const hours = Math.floor(totalMins / 60);
  const mins = totalMins % 60;
  return mins > 0 ? `${hours}h ${mins}m left` : `${hours}h left`;
}

export function formatGB(bytes: number, decimals = 2): string {
  const gb = bytes / (1024 * 1024 * 1024);
  return `${gb.toLocaleString("id-ID", {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  })} GB`;
}
