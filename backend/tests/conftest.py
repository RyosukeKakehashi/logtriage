"""Shared pytest fixtures for async database and FastAPI integration tests."""

from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.database import Base, create_engine_for_url, get_db
from app.main import create_app


@pytest.fixture
async def db_session(tmp_path: Path) -> AsyncGenerator[AsyncSession]:
    """Provide an isolated async SQLite session per test case."""
    db_path = tmp_path / "test_logtriage.db"
    test_engine = create_engine_for_url(f"sqlite+aiosqlite:///{db_path}")

    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(
        bind=test_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )

    async with session_factory() as session:
        yield session

    await test_engine.dispose()


@pytest.fixture
async def client(db_session: AsyncSession) -> AsyncGenerator[AsyncClient]:
    """Provide an httpx.AsyncClient wired to a test FastAPI app and isolated DB."""
    test_app = create_app()

    async def _override_get_db() -> AsyncGenerator[AsyncSession]:
        yield db_session

    test_app.dependency_overrides[get_db] = _override_get_db

    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as async_client:
        yield async_client

    test_app.dependency_overrides.clear()
