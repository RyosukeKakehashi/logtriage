"""SQLAlchemy 2.0 ORM models for ingested log events and AI triage results."""

from datetime import UTC, datetime

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def _utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class LogEvent(Base):
    """Normalized security log event parsed from raw Linux logs."""

    __tablename__ = "log_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    raw_log: Mapped[str] = mapped_column(Text, nullable=False)
    src_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    dest_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    event_action: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    log_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )

    triage_result: Mapped[TriageResult | None] = relationship(
        "TriageResult",
        back_populates="log_event",
        uselist=False,
        cascade="all, delete-orphan",
    )


class TriageResult(Base):
    """AI-generated security triage analysis linked one-to-one with a LogEvent."""

    __tablename__ = "triage_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    log_event_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("log_events.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    attack_type: Mapped[str] = mapped_column(String(64), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    analyzed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )

    log_event: Mapped[LogEvent] = relationship("LogEvent", back_populates="triage_result")
