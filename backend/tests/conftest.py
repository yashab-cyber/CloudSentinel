"""Shared pytest fixtures providing isolated per-test SQLite async DB sessions."""

from __future__ import annotations

import os
import tempfile
from collections.abc import AsyncIterator
from pathlib import Path

import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

# Ensure test defaults are set before importing app settings
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("BACKGROUND_SCHEDULER_ENABLED", "false")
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


@pytest_asyncio.fixture
async def db_session(tmp_path: Path) -> AsyncIterator[AsyncSession]:
    """Provide an isolated SQLite database session per test with WAL and foreign keys."""
    db_file = tmp_path / "cloudsentinel_test.db"
    url = f"sqlite+aiosqlite:///{db_file}"
    sync_url = f"sqlite:///{db_file}"

    prev_db = os.environ.get("SQLITE_DATABASE_PATH")
    prev_url = os.environ.get("DATABASE_URL")
    os.environ["SQLITE_DATABASE_PATH"] = str(db_file)
    os.environ["DATABASE_URL"] = url
    get_settings.cache_clear()

    engine = create_async_engine(url, echo=False, connect_args={"timeout": 30})
    attach_sqlite_pragmas(engine)

    from app.db import models  # noqa: F401 - register all ORM models

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    db_session_module._active_database_url = url
    db_session_module._active_sync_database_url = sync_url
    db_session_module._active_dialect = "sqlite"

    factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as session:
        yield session
        await session.rollback()

    await engine.dispose()
    await dispose_engines()
    if prev_db is None:
        os.environ.pop("SQLITE_DATABASE_PATH", None)
    else:
        os.environ["SQLITE_DATABASE_PATH"] = prev_db
    if prev_url is None:
        os.environ.pop("DATABASE_URL", None)
    else:
        os.environ["DATABASE_URL"] = prev_url
    get_settings.cache_clear()


@pytest_asyncio.fixture
async def api_client(db_session: AsyncSession) -> AsyncIterator[AsyncClient]:
    """Provide an HTTPX AsyncClient wired directly to the FastAPI app and test SQLite DB."""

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
