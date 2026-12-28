import { Activity, AlertTriangle, CheckCircle2, RefreshCw, Shield } from "lucide-react";

interface SummaryHeaderProps {
  totalLogs: number;
  triagedCount: number;
  highCriticalCount: number;
  backendHealthy: boolean | null;
  isRefreshing: boolean;
  onRefresh: () => void;
}

/** Top navigation bar and SOC KPI summary cards. */
export function SummaryHeader({
  totalLogs,
  triagedCount,
  highCriticalCount,
  backendHealthy,
  isRefreshing,
  onRefresh,
}: SummaryHeaderProps) {
  const coveragePct = totalLogs > 0 ? Math.round((triagedCount / totalLogs) * 100) : 0;

  return (
    <header className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-100">LogTriage</h1>
            <p className="text-xs text-slate-400">AI-Assisted Mini-SIEM &amp; SOC Triage Console</p>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 rounded-full border border-slate-800 bg-slate-900/90 px-3 py-1.5 text-xs">
            <span
              className={`h-2 w-2 rounded-full ${
                backendHealthy === true
                  ? "bg-emerald-400"
                  : backendHealthy === false
                    ? "bg-red-500"
                    : "bg-slate-500"
              }`}
            />
            <span className="text-slate-300">
              {backendHealthy === true
                ? "API Online"
                : backendHealthy === false
                  ? "API Unreachable"
                  : "Checking API..."}
            </span>
          </div>

          <button
            type="button"
            onClick={onRefresh}
            disabled={isRefreshing}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isRefreshing ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
            <span>Total Logs</span>
            <Activity className="h-4 w-4 text-cyan-400" />
          </div>
          <p className="mt-2 text-3xl font-bold tabular-nums text-slate-100">{totalLogs}</p>
          <p className="mt-1 text-xs text-slate-500">Ingested Linux security events</p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
          <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
            <span>Triaged Logs</span>
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <p className="text-3xl font-bold tabular-nums text-slate-100">{triagedCount}</p>
            <span className="text-xs font-medium text-slate-400">({coveragePct}%)</span>
          </div>
          <p className="mt-1 text-xs text-slate-500">Analyzed with Gemini AI triage</p>
        </div>

        <div
          className={`rounded-xl border p-4 ${
            highCriticalCount > 0
              ? "border-red-500/40 bg-red-950/20"
              : "border-slate-800 bg-slate-900/80"
          }`}
        >
          <div className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-slate-400">
            <span>High / Critical Alerts</span>
            <AlertTriangle
              className={`h-4 w-4 ${highCriticalCount > 0 ? "text-red-400" : "text-slate-500"}`}
            />
          </div>
          <p
            className={`mt-2 text-3xl font-bold tabular-nums ${
              highCriticalCount > 0 ? "text-red-300" : "text-slate-100"
            }`}
          >
            {highCriticalCount}
          </p>
          <p className="mt-1 text-xs text-slate-500">Requires immediate SOC attention</p>
        </div>
      </div>
    </header>
  );
}
