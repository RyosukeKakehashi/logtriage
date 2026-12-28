/** Supported parsed log source types returned by the backend. */
export type SourceType = "sshd" | "nftables" | "unknown";

/** Security incident severity levels assigned by the AI triage agent. */
export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

/** AI-generated triage analysis attached to a log event. */
export interface TriageResult {
  id: number;
  log_event_id: number;
  severity: Severity;
  attack_type: string;
  summary: string;
  recommended_action: string;
  confidence_score: number;
  analyzed_at: string;
}

/** Normalized security log event with optional nested triage result. */
export interface LogEvent {
  id: number;
  source_type: SourceType;
  raw_log: string;
  src_ip: string | null;
  dest_port: number | null;
  event_action: string;
  log_timestamp: string | null;
  ingested_at: string;
  triage_result: TriageResult | null;
}

/** Paginated list response from GET /api/v1/logs. */
export interface LogListResponse {
  items: LogEvent[];
  total: number;
  limit: number;
  offset: number;
}
