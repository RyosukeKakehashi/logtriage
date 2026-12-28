"""Pydantic schemas for Gemini Structured Output and persisted triage results."""

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    """Security incident severity classification."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class TriageOutput(BaseModel):
    """Structured output schema used with google-genai for AI log triage."""

    severity: Severity = Field(
        ...,
        description="Assessed severity level of the log event.",
    )
    attack_type: str = Field(
        ...,
        min_length=1,
        max_length=64,
        description=(
            "Short attack or activity classification "
            "(e.g., ssh_brute_force, port_scan, benign)."
        ),
    )
    summary: str = Field(
        ...,
        min_length=1,
        description="Concise analytical summary explaining what the log event indicates.",
    )
    recommended_action: str = Field(
        ...,
        min_length=1,
        description=(
            "Actionable mitigation guidance, such as an nftables rule or investigation step."
        ),
    )
    confidence_score: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Model confidence score between 0.0 and 1.0.",
    )


class TriageResultRead(TriageOutput):
    """API response schema representing a stored triage result."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    log_event_id: int
    analyzed_at: datetime
