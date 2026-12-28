"""Async SQLAlchemy 2.0 engine, session factory, and database lifecycle helpers."""

from collections.abc import AsyncGenerator
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.core.config import settings


class Base(DeclarativeBase):
    """Declarative base class for all ORM models."""


def create_engine_for_url(database_url: str, *, echo: bool = False) -> AsyncEngine:
    """Create an async SQLAlchemy engine with SQLite foreign-key enforcement."""
    async_engine = create_async_engine(database_url, echo=echo)

    if database_url.startswith("sqlite"):

        @event.listens_for(async_engine.sync_engine, "connect")
        def _enable_sqlite_foreign_keys(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return async_engine


engine: AsyncEngine = create_engine_for_url(settings.database_url, echo=settings.debug)

async_session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
)


async def init_db() -> None:
    """Create all database tables defined on Base.metadata."""
    # Ensure ORM models are imported so their table definitions are registered.
    import app.models.log  # noqa: F401

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_db() -> AsyncGenerator[AsyncSession]:
    """FastAPI dependency yielding an async database session."""
    async with async_session_factory() as session:
        yield session
