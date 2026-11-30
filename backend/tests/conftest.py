"""Shared pytest fixtures supporting real PostgreSQL 18 and isolated async DB sessions."""

from __future__ import annotations

import asyncio
import os
import tempfile
from collections.abc import AsyncIterator
from pathlib import Path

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
from app.db import session as db_session_module  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import attach_sqlite_pragmas, dispose_engines, get_db_session  # noqa: E402
from app.main import app  # noqa: E402

_POSTGRES_AVAILABLE: bool | None = None


async def _is_postgres_available(url: str) -> bool:
    global _POSTGRES_AVAILABLE
    if not url.startswith("postgresql"):
        return False
    if _POSTGRES_AVAILABLE is not None:
        return _POSTGRES_AVAILABLE
    probe = create_async_engine(url, echo=False)
    try:
        async with asyncio.timeout(2.0):
            async with probe.connect() as conn:
                await conn.execute(text("SELECT 1"))
        _POSTGRES_AVAILABLE = True
    except Exception:
        _POSTGRES_AVAILABLE = False
    finally:
        await probe.dispose()
    return _POSTGRES_AVAILABLE


@pytest_asyncio.fixture
async def db_session(tmp_path: Path) -> AsyncIterator[AsyncSession]:
    """Provide an isolated database session per test (PostgreSQL or automatic SQLite fallback)."""
    cfg = get_settings()
    explicit_url = os.environ.get("TEST_DATABASE_URL")
    if explicit_url:
        url = explicit_url
    elif await _is_postgres_available(cfg.database_url):
        url = cfg.database_url
    elif cfg.db_fallback_to_sqlite:
        url = f"sqlite+aiosqlite:///{tmp_path / 'cloudsentinel_test.db'}"
    else:
        url = cfg.database_url

    is_pg = url.startswith("postgresql")
    kwargs: dict = {"echo": False}
    if not is_pg:
        kwargs["connect_args"] = {"timeout": 30}
    engine = create_async_engine(url, **kwargs)
    if not is_pg:
        attach_sqlite_pragmas(engine)

    from app.db import models  # noqa: F401 - register all ORM models

    async with engine.begin() as conn:
        if not is_pg:
            await conn.run_sync(Base.metadata.create_all)

    db_session_module._active_database_url = url
    db_session_module._active_sync_database_url = (
        "sqlite:///" + url.removeprefix("sqlite+aiosqlite:///")
        if url.startswith("sqlite+aiosqlite:///")
        else cfg.database_sync_url
    )
    db_session_module._active_dialect = "postgresql" if is_pg else "sqlite"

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
