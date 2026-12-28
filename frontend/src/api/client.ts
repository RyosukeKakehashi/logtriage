import type { LogEvent, LogListResponse, SourceType, TriageResult } from "../types/log";

// Empty default uses same-origin requests (proxied by Vite in dev and Nginx in Docker).
const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, "") ?? "";

/** Structured error thrown when a backend API call fails. */
export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function parseErrorMessage(response: Response): Promise<string> {
  try {
    const data = (await response.json()) as { detail?: string | Array<{ msg?: string }> };
    if (typeof data.detail === "string" && data.detail.trim()) {
      return data.detail;
    }
    if (Array.isArray(data.detail) && data.detail.length > 0) {
      return data.detail.map((entry) => entry.msg ?? "Validation error").join("; ");
    }
  } catch {
    // Ignore JSON parse failure and fall back to status text.
  }
  return response.statusText || `Request failed with status ${response.status}`;
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...init?.headers,
    },
  });

  if (!response.ok) {
    const detail = await parseErrorMessage(response);
    throw new ApiError(response.status, detail);
  }

  return (await response.json()) as T;
}

export interface FetchLogsParams {
  srcIp?: string;
  sourceType?: SourceType | "";
  limit?: number;
  offset?: number;
}

/** Retrieve paginated log events matching optional filter criteria. */
export async function fetchLogs(params: FetchLogsParams = {}): Promise<LogListResponse> {
  const search = new URLSearchParams();
  if (params.srcIp?.trim()) {
    search.set("src_ip", params.srcIp.trim());
  }
  if (params.sourceType) {
    search.set("source_type", params.sourceType);
  }
  if (params.limit !== undefined) {
    search.set("limit", String(params.limit));
  }
  if (params.offset !== undefined) {
    search.set("offset", String(params.offset));
  }

  const query = search.toString();
  return requestJson<LogListResponse>(`/api/v1/logs${query ? `?${query}` : ""}`);
}

/** Ingest one or more raw Linux log lines into the SIEM backend. */
export async function ingestLogs(lines: string[], autoTriage = false): Promise<LogEvent[]> {
  const query = autoTriage ? "?auto_triage=true" : "";
  return requestJson<LogEvent[]>(`/api/v1/logs${query}`, {
    method: "POST",
    body: JSON.stringify({ logs: lines }),
  });
}

/** Trigger AI security triage for a single log event by ID. */
export async function triageLog(logId: number): Promise<TriageResult> {
  return requestJson<TriageResult>(`/api/v1/logs/${logId}/triage`, {
    method: "POST",
  });
}

/** Check backend health status. */
export async function fetchHealth(): Promise<{ status: string }> {
  return requestJson<{ status: string }>("/health");
}
