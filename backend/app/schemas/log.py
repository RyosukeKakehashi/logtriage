"""Pydantic schemas for log ingestion and query endpoints."""

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.triage import TriageResultRead


class SourceType(StrEnum):
    """Supported log source types."""

    SSHD = "sshd"
    NFTABLES = "nftables"
    UNKNOWN = "unknown"


class LogIngestRequest(BaseModel):
    """Request payload accepting either a single raw log line or a list of lines."""

    logs: str | list[str] = Field(
        ...,
        description="A single raw log line or a non-empty list of raw log lines to ingest.",
    )

    @field_validator("logs")
    @classmethod
    def validate_logs(cls, value: str | list[str]) -> str | list[str]:
        """Reject empty strings or empty/blank log batches."""
        if isinstance(value, str):
            if not value.strip():
                raise ValueError("Log string must not be empty or whitespace only.")
            return value

        if not value:
            raise ValueError("Log list must contain at least one log line.")

        if any(not line.strip() for line in value):
            raise ValueError("Log list must not contain empty or whitespace-only entries.")

        return value

    def to_list(self) -> list[str]:
        """Return raw log entries normalized as a list of strings."""
        if isinstance(self.logs, str):
            return [self.logs]
        return self.logs


class LogEventRead(BaseModel):
    """API response schema for a parsed and persisted log event."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    source_type: SourceType
    raw_log: str
    src_ip: str | None = None
    dest_port: int | None = None
    event_action: str
    log_timestamp: datetime | None = None
    ingested_at: datetime


class LogEventDetail(LogEventRead):
    """Detailed log event response including an optional nested AI triage result."""

    triage_result: TriageResultRead | None = None


class LogEventListResponse(BaseModel):
    """Paginated response wrapper for log event listing."""

    items: list[LogEventDetail]
    total: int
    limit: int
    offset: int
