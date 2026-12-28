import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  MinusCircle,
} from "lucide-react";

type StatusKind =
  | "secure"
  | "warning"
  | "critical"
  | "unknown"
  | "not_applicable"
  | "allow"
  | "deny"
  | "orphaned"
  | "baseline"
  | "modified"
  | "missing"
  | "open"
  | "acknowledged"
  | "resolved"
  | "high"
  | "medium"
  | "low";

const CONFIG: Record<
  StatusKind,
  { label: string; bg: string; color: string; Icon: typeof CheckCircle2 }
> = {
  secure: {
    label: "Secure",
    bg: "var(--status-secure-bg)",
    color: "var(--status-secure-text)",
    Icon: CheckCircle2,
  },
  baseline: {
    label: "Baseline",
    bg: "var(--status-secure-bg)",
    color: "var(--status-secure-text)",
    Icon: CheckCircle2,
  },
  resolved: {
    label: "Resolved",
    bg: "var(--status-secure-bg)",
    color: "var(--status-secure-text)",
    Icon: CheckCircle2,
  },
  allow: {
    label: "Allow",
    bg: "var(--status-secure-bg)",
    color: "var(--status-secure-text)",
    Icon: CheckCircle2,
  },
  warning: {
    label: "Warning",
    bg: "var(--status-warning-bg)",
    color: "var(--status-warning-text)",
    Icon: AlertTriangle,
  },
  orphaned: {
    label: "Orphaned",
    bg: "var(--status-warning-bg)",
    color: "var(--status-warning-text)",
    Icon: AlertTriangle,
  },
  modified: {
    label: "Modified",
    bg: "var(--status-warning-bg)",
    color: "var(--status-warning-text)",
    Icon: AlertTriangle,
  },
  acknowledged: {
    label: "Acknowledged",
    bg: "var(--status-warning-bg)",
    color: "var(--status-warning-text)",
    Icon: AlertTriangle,
  },
  medium: {
    label: "Medium",
    bg: "var(--status-warning-bg)",
    color: "var(--status-warning-text)",
    Icon: AlertTriangle,
  },
  critical: {
    label: "Critical",
    bg: "var(--status-critical-bg)",
    color: "var(--status-critical-text)",
    Icon: AlertCircle,
  },
  missing: {
    label: "Missing",
    bg: "var(--status-critical-bg)",
    color: "var(--status-critical-text)",
    Icon: AlertCircle,
  },
  open: {
    label: "Open",
    bg: "var(--status-critical-bg)",
    color: "var(--status-critical-text)",
    Icon: AlertCircle,
  },
  high: {
    label: "High",
    bg: "var(--status-critical-bg)",
    color: "var(--status-critical-text)",
    Icon: AlertCircle,
  },
  unknown: {
    label: "Unknown",
    bg: "var(--status-unknown-bg)",
    color: "var(--status-unknown-text)",
    Icon: HelpCircle,
  },
  deny: {
    label: "Deny",
    bg: "var(--status-unknown-bg)",
    color: "var(--status-unknown-text)",
    Icon: MinusCircle,
  },
  low: {
    label: "Low",
    bg: "var(--status-unknown-bg)",
    color: "var(--status-unknown-text)",
    Icon: MinusCircle,
  },
  not_applicable: {
    label: "Not Applicable",
    bg: "var(--status-na-bg)",
    color: "var(--status-na-text)",
    Icon: MinusCircle,
  },
};

export function StatusBadge({ status, label }: { status: string; label?: string }) {
  const entry = CONFIG[(status as StatusKind) ?? "unknown"] ?? CONFIG.unknown;
  const Icon = entry.Icon;
  return (
    <span
      className="inline-flex items-center gap-1.5 px-2.5 py-0.5 text-xs font-medium"
      style={{
        background: entry.bg,
        color: entry.color,
        border: `1px solid ${entry.color}33`,
        borderRadius: "var(--radius-badge)",
      }}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{label ?? entry.label}</span>
    </span>
  );
}
