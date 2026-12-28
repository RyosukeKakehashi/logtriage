"""REST API routes for ingesting, querying, and AI-triaging security log events."""

from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from app.core.database import get_db
from app.models.log import LogEvent, TriageResult
from app.schemas.log import (
    LogEventDetail,
    LogEventListResponse,
    LogEventRead,
    LogIngestRequest,
    SourceType,
)
from app.schemas.triage import TriageResultRead
from app.services.agent import (
    TriageAPIError,
    TriageConfigError,
    run_background_triage,
    triage_log_event,
)
from app.services.parser import parse_log

router = APIRouter(prefix="/logs", tags=["logs"])

DbSession = Annotated[AsyncSession, Depends(get_db)]


def _build_background_session_factory(
    db: AsyncSession,
) -> async_sessionmaker[AsyncSession] | None:
    """Build an async session factory sharing the current session's AsyncEngine."""
    if isinstance(db.bind, AsyncEngine):
        return async_sessionmaker(
            bind=db.bind,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return None


@router.post(
    "",
    response_model=list[LogEventRead],
    status_code=status.HTTP_201_CREATED,
    summary="Ingest one or more raw security log lines",
)
async def ingest_logs(
    payload: LogIngestRequest,
    db: DbSession,
    background_tasks: BackgroundTasks,
    auto_triage: Annotated[
        bool,
        Query(
            description=(
                "When true, trigger asynchronous background AI triage for each ingested log."
            )
        ),
    ] = False,
) -> list[LogEvent]:
    """Parse raw log lines, persist LogEvent records, and optionally schedule AI triage."""
    events: list[LogEvent] = []
    for raw_line in payload.to_list():
        parsed = parse_log(raw_line)
        events.append(
            LogEvent(
                source_type=parsed.source_type.value,
                raw_log=raw_line,
                src_ip=parsed.src_ip,
                dest_port=parsed.dest_port,
                event_action=parsed.event_action,
                log_timestamp=parsed.log_timestamp,
            )
        )

    db.add_all(events)
    await db.commit()
    for event in events:
        await db.refresh(event)

    if auto_triage:
        log_ids = [event.id for event in events]
        bg_factory = _build_background_session_factory(db)
        background_tasks.add_task(run_background_triage, log_ids, bg_factory)

    return events


@router.get(
    "",
    response_model=LogEventListResponse,
    summary="List ingested log events with filtering and pagination",
)
async def list_logs(
    db: DbSession,
    src_ip: Annotated[
        str | None,
        Query(description="Filter events by exact source IP address."),
    ] = None,
    source_type: Annotated[
        SourceType | None,
        Query(description="Filter events by parsed log source type."),
    ] = None,
    limit: Annotated[
        int,
        Query(ge=1, le=500, description="Maximum number of log events to return."),
    ] = 50,
    offset: Annotated[
        int,
        Query(ge=0, description="Number of log events to skip for pagination."),
    ] = 0,
) -> LogEventListResponse:
    """Return a paginated list of stored log events with nested triage results."""
    filters = []
    if src_ip is not None:
        filters.append(LogEvent.src_ip == src_ip)
    if source_type is not None:
        filters.append(LogEvent.source_type == source_type.value)

    count_stmt = select(func.count()).select_from(LogEvent).where(*filters)
    total = int((await db.execute(count_stmt)).scalar_one())

    items_stmt = (
        select(LogEvent)
        .options(selectinload(LogEvent.triage_result))
        .where(*filters)
        .order_by(LogEvent.ingested_at.desc(), LogEvent.id.desc())
        .limit(limit)
        .offset(offset)
    )
    items = list((await db.execute(items_stmt)).scalars().all())

    return LogEventListResponse(
        items=[LogEventDetail.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{log_id}",
    response_model=LogEventDetail,
    summary="Retrieve a single log event by ID",
)
async def get_log_detail(
    log_id: int,
    db: DbSession,
) -> LogEvent:
    """Return a single log event with its nested triage_result when present."""
    stmt = (
        select(LogEvent)
        .options(selectinload(LogEvent.triage_result))
        .where(LogEvent.id == log_id)
    )
    event = (await db.execute(stmt)).scalar_one_or_none()
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Log event {log_id} not found.",
        )

    return event


@router.post(
    "/{log_id}/triage",
    response_model=TriageResultRead,
    summary="Run AI security triage on a specific log event",
)
async def run_log_triage(
    log_id: int,
    db: DbSession,
) -> TriageResult:
    """Execute Gemini AI triage for a log event and persist or update the result."""
    event = await db.get(LogEvent, log_id)
    if event is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Log event {log_id} not found.",
        )

    try:
        return await triage_log_event(db, event)
    except (TriageConfigError, TriageAPIError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
