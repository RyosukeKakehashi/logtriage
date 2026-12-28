import { useState } from "react";
import { Check, Copy, FileText, Loader2, Sparkles, Terminal } from "lucide-react";

import type { LogEvent } from "../types/log";
import { SeverityBadge } from "./SeverityBadge";

interface LogDetailPanelProps {
  log: LogEvent | null;
  isTriaging: boolean;
  onTriageLog: (logId: number) => void;
}

/** Right-hand inspection panel displaying raw log metadata and AI triage output. */
export function LogDetailPanel({ log, isTriaging, onTriageLog }: LogDetailPanelProps) {
  const [copiedField, setCopiedField] = useState<"action" | "raw" | null>(null);

  const handleCopy = async (text: string, field: "action" | "raw") => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(field);
      window.setTimeout(() => {
        setCopiedField((current) => (current === field ? null : current));
      }, 2000);
    } catch {
      // Clipboard API may be unavailable in restricted contexts.
    }
  };

  if (!log) {
    return (
      <aside className="flex h-full min-h-[360px] flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-900/50 p-6 text-center">
        <FileText className="mb-3 h-8 w-8 text-slate-600" />
        <h3 className="text-sm font-medium text-slate-300">No Event Selected</h3>
        <p className="mt-1 max-w-xs text-xs text-slate-500">
          Select a row from the security events table to inspect raw log details and AI triage
          recommendations.
        </p>
      </aside>
    );
  }

  const triage = log.triage_result;
  const confidencePct = triage ? Math.round(triage.confidence_score * 100) : 0;

  return (
    <aside className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/80 p-5">
      <div className="flex items-start justify-between gap-3 border-b border-slate-800 pb-4">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-base font-semibold text-slate-100">Event #{log.id}</h2>
            <SeverityBadge severity={triage?.severity} />
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Ingested {new Date(log.ingested_at).toLocaleString()}
          </p>
        </div>

        <button
          type="button"
          disabled={isTriaging}
          onClick={() => onTriageLog(log.id)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {isTriaging ? (
            <>
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
              Running...
            </>
          ) : (
            <>
              <Sparkles className="h-3.5 w-3.5" />
              {triage ? "Re-run Triage" : "Run AI Triage"}
            </>
          )}
        </button>
      </div>

      {/* Parsed metadata grid */}
      <div className="grid grid-cols-2 gap-3 text-xs">
        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
          <span className="block text-[11px] uppercase tracking-wider text-slate-500">
            Source Type
          </span>
          <span className="mt-0.5 block font-mono font-medium text-slate-200">
            {log.source_type}
          </span>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
          <span className="block text-[11px] uppercase tracking-wider text-slate-500">
            Event Action
          </span>
          <span className="mt-0.5 block font-mono font-medium text-slate-200">
            {log.event_action}
          </span>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
          <span className="block text-[11px] uppercase tracking-wider text-slate-500">
            Source IP
          </span>
          <span className="mt-0.5 block font-mono font-medium text-cyan-300">
            {log.src_ip ?? "—"}
          </span>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
          <span className="block text-[11px] uppercase tracking-wider text-slate-500">
            Destination Port
          </span>
          <span className="mt-0.5 block font-mono font-medium text-slate-200">
            {log.dest_port ?? "—"}
          </span>
        </div>
      </div>

      {/* Raw log payload */}
      <div className="space-y-1.5">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Raw Log
          </span>
          <button
            type="button"
            onClick={() => handleCopy(log.raw_log, "raw")}
            className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] text-slate-400 transition hover:bg-slate-800 hover:text-slate-200"
          >
            {copiedField === "raw" ? (
              <>
                <Check className="h-3 w-3 text-emerald-400" />
                Copied
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" />
                Copy
              </>
            )}
          </button>
        </div>
        <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-relaxed text-slate-300">
          {log.raw_log}
        </pre>
      </div>

      {/* AI Triage section */}
      <div className="space-y-3 border-t border-slate-800 pt-4">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            AI Triage Analysis
          </h3>
          {triage && (
            <span className="text-[11px] text-slate-500">
              Analyzed {new Date(triage.analyzed_at).toLocaleString()}
            </span>
          )}
        </div>

        {triage ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <div>
                <span className="block text-[11px] uppercase tracking-wider text-slate-500">
                  Attack Type
                </span>
                <span className="mt-0.5 block font-mono text-sm font-semibold text-slate-100">
                  {triage.attack_type}
                </span>
              </div>

              <div className="w-36">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-slate-400">Confidence</span>
                  <span className="font-mono font-semibold text-slate-200">{confidencePct}%</span>
                </div>
                <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="h-full rounded-full bg-cyan-400"
                    style={{ width: `${confidencePct}%` }}
                  />
                </div>
              </div>
            </div>

            <div>
              <span className="mb-1 block text-xs font-medium text-slate-400">Summary</span>
              <p className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 text-xs leading-relaxed text-slate-200">
                {triage.summary}
              </p>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400">
                  <Terminal className="h-3.5 w-3.5 text-cyan-400" />
                  Recommended Action
                </span>
                <button
                  type="button"
                  onClick={() => handleCopy(triage.recommended_action, "action")}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] font-medium text-slate-200 transition hover:bg-slate-700"
                >
                  {copiedField === "action" ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-400" />
                      Copied!
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      Copy Rule
                    </>
                  )}
                </button>
              </div>
              <pre className="overflow-x-auto whitespace-pre-wrap break-words rounded-lg border border-cyan-500/20 bg-slate-950 p-3 font-mono text-xs leading-relaxed text-emerald-300">
                <code>{triage.recommended_action}</code>
              </pre>
            </div>
          </div>
        ) : (
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-center">
            <p className="text-xs text-slate-400">
              This log event has not been triaged by Gemini yet.
            </p>
            <p className="mt-1 text-[11px] text-slate-500">
              Click <span className="font-medium text-cyan-300">Run AI Triage</span> above to
              investigate IP history and generate remediation advice.
            </p>
          </div>
        )}
      </div>
    </aside>
  );
}
