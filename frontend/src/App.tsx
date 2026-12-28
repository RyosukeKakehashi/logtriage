import { useCallback, useEffect, useState, type FormEvent } from "react";
import { AlertCircle, X } from "lucide-react";

import { ApiError, fetchHealth, fetchLogs, ingestLogs, triageLog } from "./api/client";
import { IngestPanel } from "./components/IngestPanel";
import { LogDetailPanel } from "./components/LogDetailPanel";
import { LogTable } from "./components/LogTable";
import { SummaryHeader } from "./components/SummaryHeader";
import type { LogEvent, SourceType } from "./types/log";

const PAGE_SIZE = 20;
const SUMMARY_FETCH_LIMIT = 500;

interface DashboardStats {
  totalLogs: number;
  triagedCount: number;
  highCriticalCount: number;
}

/** Root SOC dashboard application for LogTriage. */
export function App() {
  const [logs, setLogs] = useState<LogEvent[]>([]);
  const [totalFiltered, setTotalFiltered] = useState(0);
  const [stats, setStats] = useState<DashboardStats>({
    totalLogs: 0,
    triagedCount: 0,
    highCriticalCount: 0,
  });

  const [sourceFilter, setSourceFilter] = useState<SourceType | "">("");
  const [ipFilterInput, setIpFilterInput] = useState("");
  const [appliedIpFilter, setAppliedIpFilter] = useState("");
  const [offset, setOffset] = useState(0);

  const [selectedLog, setSelectedLog] = useState<LogEvent | null>(null);
  const [triagingIds, setTriagingIds] = useState<Set<number>>(new Set());
  const [isLoading, setIsLoading] = useState(true);
  const [backendHealthy, setBackendHealthy] = useState<boolean | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const loadDashboard = useCallback(async () => {
    setIsLoading(true);
    try {
      const [filteredRes, summaryRes] = await Promise.all([
        fetchLogs({
          srcIp: appliedIpFilter || undefined,
          sourceType: sourceFilter,
          limit: PAGE_SIZE,
          offset,
        }),
        fetchLogs({ limit: SUMMARY_FETCH_LIMIT, offset: 0 }),
      ]);

      setLogs(filteredRes.items);
      setTotalFiltered(filteredRes.total);
      setBackendHealthy(true);

      const triaged = summaryRes.items.filter((item) => item.triage_result !== null);
      const highCritical = triaged.filter(
        (item) =>
          item.triage_result?.severity === "HIGH" || item.triage_result?.severity === "CRITICAL",
      );

      setStats({
        totalLogs: summaryRes.total,
        triagedCount: triaged.length,
        highCriticalCount: highCritical.length,
      });

      // Keep the selected event synchronized with freshly loaded data.
      setSelectedLog((current) => {
        if (!current) {
          return filteredRes.items[0] ?? null;
        }
        return (
          filteredRes.items.find((item) => item.id === current.id) ??
          summaryRes.items.find((item) => item.id === current.id) ??
          current
        );
      });
    } catch (err) {
      setBackendHealthy(false);
      setErrorBanner(
        err instanceof ApiError
          ? `API Error (${err.status}): ${err.message}`
          : "Failed to reach LogTriage backend API. Verify the backend server is running.",
      );
    } finally {
      setIsLoading(false);
    }
  }, [appliedIpFilter, offset, sourceFilter]);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  useEffect(() => {
    fetchHealth()
      .then(() => setBackendHealthy(true))
      .catch(() => setBackendHealthy(false));
  }, []);

  const handleIngest = async (lines: string[], autoTriage: boolean) => {
    setErrorBanner(null);
    try {
      const created = await ingestLogs(lines, autoTriage);
      setOffset(0);
      await loadDashboard();
      if (created.length > 0) {
        const newest = created[created.length - 1];
        setSelectedLog({ ...newest, triage_result: null });
      }
    } catch (err) {
      setErrorBanner(
        err instanceof ApiError
          ? `Ingestion failed (${err.status}): ${err.message}`
          : "Failed to ingest log events.",
      );
      throw err;
    }
  };

  const handleTriageLog = async (logId: number) => {
    setErrorBanner(null);
    setTriagingIds((prev) => new Set(prev).add(logId));

    try {
      const result = await triageLog(logId);
      setLogs((prev) =>
        prev.map((item) => (item.id === logId ? { ...item, triage_result: result } : item)),
      );
      setSelectedLog((current) =>
        current && current.id === logId ? { ...current, triage_result: result } : current,
      );
      await loadDashboard();
    } catch (err) {
      setErrorBanner(
        err instanceof ApiError
          ? `AI Triage failed (${err.status}): ${err.message}`
          : "AI Triage request failed unexpectedly.",
      );
    } finally {
      setTriagingIds((prev) => {
        const next = new Set(prev);
        next.delete(logId);
        return next;
      });
    }
  };

  const handleSourceFilterChange = (nextSource: SourceType | "") => {
    setSourceFilter(nextSource);
    setOffset(0);
  };

  const handleApplyIpFilter = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setAppliedIpFilter(ipFilterInput.trim());
    setOffset(0);
  };

  const handleClearFilters = () => {
    setSourceFilter("");
    setIpFilterInput("");
    setAppliedIpFilter("");
    setOffset(0);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <div className="mx-auto max-w-[1440px] space-y-6 px-4 py-6 sm:px-6 lg:px-8">
        <SummaryHeader
          totalLogs={stats.totalLogs}
          triagedCount={stats.triagedCount}
          highCriticalCount={stats.highCriticalCount}
          backendHealthy={backendHealthy}
          isRefreshing={isLoading}
          onRefresh={() => void loadDashboard()}
        />

        {errorBanner && (
          <div
            role="alert"
            className="flex items-start justify-between gap-3 rounded-xl border border-red-500/40 bg-red-950/50 px-4 py-3 text-xs text-red-200"
          >
            <div className="flex items-start gap-2.5">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
              <p className="leading-relaxed">{errorBanner}</p>
            </div>
            <button
              type="button"
              onClick={() => setErrorBanner(null)}
              aria-label="Dismiss error"
              className="rounded p-0.5 text-red-300 transition hover:bg-red-900/50 hover:text-red-100"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        )}

        <IngestPanel onIngest={handleIngest} />

        <main className="grid grid-cols-1 gap-6 xl:grid-cols-12">
          <div className="xl:col-span-7">
            <LogTable
              logs={logs}
              total={totalFiltered}
              limit={PAGE_SIZE}
              offset={offset}
              selectedLogId={selectedLog?.id ?? null}
              sourceFilter={sourceFilter}
              ipFilterInput={ipFilterInput}
              triagingIds={triagingIds}
              isLoading={isLoading}
              onSourceFilterChange={handleSourceFilterChange}
              onIpFilterInputChange={setIpFilterInput}
              onApplyIpFilter={handleApplyIpFilter}
              onClearFilters={handleClearFilters}
              onSelectLog={setSelectedLog}
              onTriageLog={(id) => void handleTriageLog(id)}
              onPageChange={setOffset}
            />
          </div>

          <div className="xl:col-span-5">
            <div className="xl:sticky xl:top-6">
              <LogDetailPanel
                log={selectedLog}
                isTriaging={selectedLog !== null && triagingIds.has(selectedLog.id)}
                onTriageLog={(id) => void handleTriageLog(id)}
              />
            </div>
          </div>
        </main>
      </div>
    </div>
  );
}

export default App;
