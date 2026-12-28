import { useState, type FormEvent } from "react";
import { Flame, Loader2, ShieldAlert, Trash2, Upload } from "lucide-react";

import { NFTABLES_DROP_SAMPLE, SSH_BRUTE_FORCE_SAMPLE } from "../constants/samples";

interface IngestPanelProps {
  onIngest: (lines: string[], autoTriage: boolean) => Promise<void>;
}

/** Multi-line raw log ingestion form with one-click demo log presets. */
export function IngestPanel({ onIngest }: IngestPanelProps) {
  const [rawInput, setRawInput] = useState("");
  const [autoTriage, setAutoTriage] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const lines = rawInput
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);

    if (lines.length === 0) {
      return;
    }

    setIsSubmitting(true);
    setStatusMessage(null);
    try {
      await onIngest(lines, autoTriage);
      setRawInput("");
      setStatusMessage(
        `Ingested ${lines.length} log event${lines.length > 1 ? "s" : ""}${
          autoTriage ? " (background AI triage scheduled)" : ""
        }.`,
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleLoadSample = (sample: string) => {
    setRawInput(sample);
    setStatusMessage(null);
  };

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">Log Ingestion</h2>
          <p className="text-xs text-slate-400">
            Paste one or more Linux syslog lines (sshd, nftables) to parse and store.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => handleLoadSample(SSH_BRUTE_FORCE_SAMPLE)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-orange-500/30 bg-orange-500/10 px-2.5 py-1.5 text-xs font-medium text-orange-300 transition hover:bg-orange-500/20"
          >
            <Flame className="h-3.5 w-3.5" />
            SSH Brute Force Sample
          </button>

          <button
            type="button"
            onClick={() => handleLoadSample(NFTABLES_DROP_SAMPLE)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1.5 text-xs font-medium text-cyan-300 transition hover:bg-cyan-500/20"
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            nftables Drop Sample
          </button>

          {rawInput.length > 0 && (
            <button
              type="button"
              onClick={() => {
                setRawInput("");
                setStatusMessage(null);
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-700"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear
            </button>
          )}
        </div>
      </div>

      <form onSubmit={handleSubmit} className="space-y-3">
        <textarea
          value={rawInput}
          onChange={(e) => setRawInput(e.target.value)}
          rows={4}
          placeholder="Dec 27 14:10:01 bastion-01 sshd[10412]: Failed password for root from 203.0.113.42 port 54321 ssh2"
          className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs leading-relaxed text-slate-100 placeholder-slate-600 focus:border-cyan-500 focus:outline-none focus:ring-1 focus:ring-cyan-500"
        />

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-4">
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={autoTriage}
                onChange={(e) => setAutoTriage(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-950 text-cyan-500 focus:ring-cyan-500"
              />
              Auto-triage in background
            </label>
            {statusMessage && <span className="text-xs text-emerald-400">{statusMessage}</span>}
          </div>

          <button
            type="submit"
            disabled={isSubmitting || rawInput.trim().length === 0}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isSubmitting ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Upload className="h-3.5 w-3.5" />
            )}
            Ingest Logs
          </button>
        </div>
      </form>
    </section>
  );
}
