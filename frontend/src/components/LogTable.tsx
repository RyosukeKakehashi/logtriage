import type { FormEvent } from "react";
import { ChevronLeft, ChevronRight, Filter, Loader2, Search, Sparkles, X } from "lucide-react";

import type { LogEvent, SourceType } from "../types/log";
import { SeverityBadge } from "./SeverityBadge";

interface LogTableProps {
  logs: LogEvent[];
  total: number;
  limit: number;
  offset: number;
  selectedLogId: number | null;
  sourceFilter: SourceType | "";
  ipFilterInput: string;
  triagingIds: Set<number>;
  isLoading: boolean;
  onSourceFilterChange: (source: SourceType | "") => void;
  onIpFilterInputChange: (ip: string) => void;
  onApplyIpFilter: (event: FormEvent<HTMLFormElement>) => void;
  onClearFilters: () => void;
  onSelectLog: (log: LogEvent) => void;
  onTriageLog: (logId: number) => void;
  onPageChange: (nextOffset: number) => void;
}

const SOURCE_BADGE_STYLES: Record<SourceType, string> = {
  sshd: "border-indigo-500/30 bg-indigo-500/15 text-indigo-300",
  nftables: "border-cyan-500/30 bg-cyan-500/15 text-cyan-300",
  unknown: "border-slate-700 bg-slate-800 text-slate-400",
};

function formatTimestamp(ts: string | null): string {
  if (!ts) {
    return "—";
  }
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) {
    return ts;
  }
  return date.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/** Filterable, paginated security event table with per-row AI triage actions. */
export function LogTable({
  logs,
  total,
  limit,
  offset,
  selectedLogId,
  sourceFilter,
  ipFilterInput,
  triagingIds,
  isLoading,
  onSourceFilterChange,
  onIpFilterInputChange,
  onApplyIpFilter,
  onClearFilters,
  onSelectLog,
  onTriageLog,
  onPageChange,
}: LogTableProps) {
  const hasFilters = sourceFilter !== "" || ipFilterInput.trim() !== "";
  const rangeStart = total === 0 ? 0 : offset + 1;
  const rangeEnd = Math.min(offset + logs.length, total);
  const canPrev = offset > 0;
  const canNext = offset + limit < total;

  return (
    <section className="flex flex-col rounded-xl border border-slate-800 bg-slate-900/80">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 p-4">
        <div className="flex items-center gap-2">
          <Filter className="h-4 w-4 text-slate-400" />
          <h2 className="text-sm font-semibold text-slate-100">Security Events</h2>
          <span className="rounded-full bg-slate-800 px-2 py-0.5 text-xs tabular-nums text-slate-400">
            {total}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter by source type"
            value={sourceFilter}
            onChange={(e) => onSourceFilterChange(e.target.value as SourceType | "")}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="">All Sources</option>
            <option value="sshd">sshd</option>
            <option value="nftables">nftables</option>
            <option value="unknown">unknown</option>
          </select>

          <form onSubmit={onApplyIpFilter} className="flex items-center gap-1.5">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                type="text"
                value={ipFilterInput}
                onChange={(e) => onIpFilterInputChange(e.target.value)}
                placeholder="Filter by src_ip..."
                className="w-44 rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-2.5 font-mono text-xs text-slate-200 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              className="rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700"
            >
              Filter
            </button>
          </form>

          {hasFilters && (
            <button
              type="button"
              onClick={onClearFilters}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2 py-1.5 text-xs text-slate-400 transition hover:bg-slate-800 hover:text-slate-200"
            >
              <X className="h-3.5 w-3.5" />
              Reset
            </button>
          )}
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              <th className="px-4 py-2.5">ID</th>
              <th className="px-3 py-2.5">Time</th>
              <th className="px-3 py-2.5">Source</th>
              <th className="px-3 py-2.5">Source IP</th>
              <th className="px-3 py-2.5">Port</th>
              <th className="px-3 py-2.5">Action</th>
              <th className="px-3 py-2.5">Severity</th>
              <th className="px-4 py-2.5 text-right">Triage</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {isLoading && logs.length === 0 ? (
              <tr>
                <td colSpan={8} className="px-4 py-12 text-center text-slate-400">
                  <Loader2 className="mx-auto mb-2 h-5 w-5 animate-spin text-cyan-400" />
                  Loading security logs...
                </td>
              </tr>
            ) : logs.length === 0 ? (
              <tr>
                <td colSpan={8} className="px-4 py-12 text-center text-slate-500">
                  No log events found. Use the ingestion panel above or load a sample log set.
                </td>
              </tr>
            ) : (
              logs.map((log) => {
                const isSelected = log.id === selectedLogId;
                const isTriaging = triagingIds.has(log.id);

                return (
                  <tr
                    key={log.id}
                    onClick={() => onSelectLog(log)}
                    className={`cursor-pointer transition ${
                      isSelected
                        ? "bg-cyan-500/10 hover:bg-cyan-500/15"
                        : "hover:bg-slate-800/60"
                    }`}
                  >
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-slate-400">
                      #{log.id}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 text-slate-300">
                      {formatTimestamp(log.log_timestamp ?? log.ingested_at)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3">
                      <span
                        className={`inline-flex rounded border px-1.5 py-0.5 font-mono text-[11px] ${SOURCE_BADGE_STYLES[log.source_type]}`}
                      >
                        {log.source_type}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 font-mono text-slate-200">
                      {log.src_ip ?? "—"}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 font-mono text-slate-300">
                      {log.dest_port ?? "—"}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 font-mono text-slate-300">
                      {log.event_action}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3">
                      <SeverityBadge severity={log.triage_result?.severity} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-right">
                      <button
                        type="button"
                        disabled={isTriaging}
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectLog(log);
                          onTriageLog(log.id);
                        }}
                        className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 text-xs font-medium text-cyan-300 transition hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        {isTriaging ? (
                          <>
                            <Loader2 className="h-3 w-3 animate-spin" />
                            Analyzing...
                          </>
                        ) : (
                          <>
                            <Sparkles className="h-3 w-3" />
                            {log.triage_result ? "Re-triage" : "Triage"}
                          </>
                        )}
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      <div className="flex items-center justify-between border-t border-slate-800 px-4 py-3 text-xs text-slate-400">
        <span>
          Showing <strong className="text-slate-200">{rangeStart}</strong>–
          <strong className="text-slate-200">{rangeEnd}</strong> of{" "}
          <strong className="text-slate-200">{total}</strong>
        </span>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={!canPrev}
            onClick={() => onPageChange(Math.max(0, offset - limit))}
            className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-slate-200 transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
            Prev
          </button>
          <button
            type="button"
            disabled={!canNext}
            onClick={() => onPageChange(offset + limit)}
            className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-slate-200 transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Next
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </section>
  );
}
