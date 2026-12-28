import type { Severity } from "../types/log";

interface SeverityBadgeProps {
  severity: Severity | null | undefined;
}

const SEVERITY_STYLES: Record<Severity, string> = {
  CRITICAL: "bg-red-500/20 text-red-300 border-red-500/40",
  HIGH: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  MEDIUM: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  LOW: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
};

/** Color-coded severity badge for SOC triage status. */
export function SeverityBadge({ severity }: SeverityBadgeProps) {
  if (!severity) {
    return (
      <span className="inline-flex items-center rounded-md border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-xs font-medium tracking-wide text-slate-400">
        UNTRIAGED
      </span>
    );
  }

  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold tracking-wide ${SEVERITY_STYLES[severity]}`}
    >
      {severity}
    </span>
  );
}
