"""Shared pytest fixtures supporting real PostgreSQL 18 and isolated async DB sessions."""

from __future__ import annotations

import os
import tempfile
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

# Ensure test defaults are set before importing app settings
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("CELERY_TASK_ALWAYS_EAGER", "true")
os.environ.setdefault("RATE_LIMIT_REQUESTS_PER_MINUTE", "10000")
os.environ.setdefault("AUTH_RATE_LIMIT_PER_MINUTE", "10000")
os.environ.setdefault("OBJECT_STORAGE_BACKEND", "local")
os.environ.setdefault(
    "OBJECT_STORAGE_LOCAL_DIR", tempfile.mkdtemp(prefix="cs_test_objects_")
)

from app.core.config import get_settings  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import dispose_engines, get_db_session  # noqa: E402
from app.main import app  # noqa: E402


def _test_db_url() -> str:
    return os.environ.get(
        "TEST_DATABASE_URL",
        get_settings().database_url,
    )


@pytest_asyncio.fixture
async def db_session() -> AsyncIterator[AsyncSession]:
    """Provide an isolated database session per test (PostgreSQL or SQLite fallback)."""
    url = _test_db_url()
    engine = create_async_engine(url, echo=False)
    is_pg = url.startswith("postgresql")

    async with engine.begin() as conn:
        if not is_pg:
            await conn.run_sync(Base.metadata.create_all)

    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        if is_pg:
            # Clean tables between tests while preserving schema & triggers from Alembic
            tables = ", ".join(f'"{t.name}"' for t in reversed(Base.metadata.sorted_tables))
            if tables:
                await session.execute(text(f"TRUNCATE TABLE {tables} RESTART IDENTITY CASCADE"))
                await session.commit()
        yield session
        await session.rollback()

    await engine.dispose()
    await dispose_engines()


@pytest_asyncio.fixture
async def api_client(db_session: AsyncSession) -> AsyncIterator[AsyncClient]:
    """Provide an HTTPX AsyncClient wired directly to the FastAPI app and test DB."""

    async def _override_db() -> AsyncIterator[AsyncSession]:
        try:
            yield db_session
            await db_session.commit()
        except Exception:
            await db_session.rollback()
            raise

    app.dependency_overrides[get_db_session] = _override_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
    app.dependency_overrides.clear()
