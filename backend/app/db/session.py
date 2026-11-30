"""Async and sync SQLAlchemy database engines with automatic SQLite fallback."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from weakref import WeakKeyDictionary

from sqlalchemy import create_engine, event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.db.base import Base

logger = logging.getLogger(__name__)

_async_engine: AsyncEngine | None = None
_async_session_factory: async_sessionmaker[AsyncSession] | None = None
_sync_engine = None
_sync_session_factory: sessionmaker[Session] | None = None

_active_database_url: str | None = None
_active_sync_database_url: str | None = None
_active_dialect: str = "postgresql"
_db_init_locks: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = WeakKeyDictionary()
_async_engines: WeakKeyDictionary[
    asyncio.AbstractEventLoop, tuple[AsyncEngine, async_sessionmaker[AsyncSession]]
] = WeakKeyDictionary()


def _get_init_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _db_init_locks.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _db_init_locks[loop] = lock
    return lock


def _derive_sync_url(async_url: str, fallback_sync_url: str) -> str:
    if async_url.startswith("sqlite+aiosqlite:///"):
        return "sqlite:///" + async_url.removeprefix("sqlite+aiosqlite:///")
    if async_url.startswith("sqlite://"):
        return async_url
    return fallback_sync_url


def _ensure_sqlite_parent_dir(db_url: str) -> None:
    if not db_url.startswith("sqlite"):
        return
    if ":memory:" in db_url:
        return
    raw_path = db_url.split(":///", 1)[-1].split("?", 1)[0]
    if raw_path:
        Path(raw_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)


def attach_sqlite_pragmas(engine) -> None:
    """Enable foreign keys, WAL mode, and busy timeout on SQLite connections."""
    sync_target = getattr(engine, "sync_engine", engine)

    @event.listens_for(sync_target, "connect")
    def _on_connect(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=30000")
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
        except Exception:
            pass
        cursor.close()


def _build_async_engine(url: str, cfg: Settings) -> AsyncEngine:
    kwargs: dict = {"echo": cfg.db_echo, "pool_pre_ping": True}
    if url.startswith("sqlite"):
        _ensure_sqlite_parent_dir(url)
        kwargs["connect_args"] = {"timeout": 30}
    else:
        kwargs["pool_size"] = cfg.db_pool_size
        kwargs["max_overflow"] = cfg.db_max_overflow
    eng = create_async_engine(url, **kwargs)
    if url.startswith("sqlite"):
        attach_sqlite_pragmas(eng)
    return eng


def _build_sync_engine(url: str):
    kwargs: dict = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        _ensure_sqlite_parent_dir(url)
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
    eng = create_engine(url, **kwargs)
    if url.startswith("sqlite"):
        attach_sqlite_pragmas(eng)
    return eng


def get_active_database_url() -> str:
    cfg = get_settings()
    return _active_database_url or cfg.database_url


def get_active_sync_database_url() -> str:
    cfg = get_settings()
    if _active_sync_database_url:
        return _active_sync_database_url
    if cfg.database_url.startswith("sqlite"):
        return _derive_sync_url(cfg.database_url, cfg.database_sync_url)
    return cfg.database_sync_url


def get_active_dialect() -> str:
    url = get_active_database_url()
    return "sqlite" if url.startswith("sqlite") else "postgresql"


async def initialize_database(force: bool = False) -> str:
    """Verify PostgreSQL connectivity or fall back cleanly to SQLite when configured."""
    global _async_engine, _async_session_factory, _sync_engine, _sync_session_factory
    global _active_database_url, _active_sync_database_url, _active_dialect

    async with _get_init_lock():
        if _active_database_url is not None and not force:
            return _active_dialect

        if force:
            await dispose_engines()

        cfg = get_settings()
        target_url = cfg.database_url
        target_sync_url = _derive_sync_url(target_url, cfg.database_sync_url)

        if target_url.startswith("sqlite"):
            _active_database_url = target_url
            _active_sync_database_url = target_sync_url
            _active_dialect = "sqlite"
            eng = get_async_engine()
            from app.db import models  # noqa: F401 - register all ORM models

            async with eng.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            logger.info("Initialized SQLite database backend at %s", target_url)
            return _active_dialect

        probe_engine = _build_async_engine(target_url, cfg)
        try:
            async with asyncio.timeout(4.0):
                async with probe_engine.connect() as conn:
                    await conn.execute(text("SELECT 1"))
            factory = async_sessionmaker(
                bind=probe_engine,
                class_=AsyncSession,
                expire_on_commit=False,
                autoflush=False,
            )
            _async_engine = probe_engine
            _async_session_factory = factory
            _async_engines[asyncio.get_running_loop()] = (probe_engine, factory)
            _active_database_url = target_url
            _active_sync_database_url = target_sync_url
            _active_dialect = "postgresql"
            return _active_dialect
        except Exception as exc:
            await probe_engine.dispose()
            if not cfg.db_fallback_to_sqlite:
                raise

            sqlite_url = cfg.sqlite_database_url
            sqlite_sync_url = cfg.sqlite_database_sync_url
            logger.warning(
                "PostgreSQL is unavailable (%s). Falling back automatically to SQLite at %s",
                exc,
                cfg.sqlite_database_path,
            )
            _active_database_url = sqlite_url
            _active_sync_database_url = sqlite_sync_url
            _active_dialect = "sqlite"

            eng = get_async_engine()
            from app.db import models  # noqa: F401 - register all ORM models

            async with eng.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            return _active_dialect


def _get_or_create_loop_engine() -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    global _async_engine, _async_session_factory
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        if _async_engine is None or _async_session_factory is None:
            cfg = get_settings()
            _async_engine = _build_async_engine(get_active_database_url(), cfg)
            _async_session_factory = async_sessionmaker(
                bind=_async_engine,
                class_=AsyncSession,
                expire_on_commit=False,
                autoflush=False,
            )
        return _async_engine, _async_session_factory

    entry = _async_engines.get(loop)
    if entry is None:
        cfg = get_settings()
        eng = _build_async_engine(get_active_database_url(), cfg)
        factory = async_sessionmaker(
            bind=eng,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
        entry = (eng, factory)
        _async_engines[loop] = entry
        if _async_engine is None:
            _async_engine = eng
            _async_session_factory = factory
    return entry


def get_async_engine() -> AsyncEngine:
    return _get_or_create_loop_engine()[0]


def get_async_session_factory() -> async_sessionmaker[AsyncSession]:
    return _get_or_create_loop_engine()[1]


async def dispose_current_loop_engine() -> None:
    """Dispose only the AsyncEngine bound to the current running event loop."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    entry = _async_engines.pop(loop, None)
    if entry is not None:
        await entry[0].dispose()


def get_sync_engine():
    global _sync_engine
    if _sync_engine is None:
        _sync_engine = _build_sync_engine(get_active_sync_database_url())
    return _sync_engine


def get_sync_session_factory() -> sessionmaker[Session]:
    global _sync_session_factory
    if _sync_session_factory is None:
        _sync_session_factory = sessionmaker(
            bind=get_sync_engine(), expire_on_commit=False, autoflush=False
        )
    return _sync_session_factory


async def get_db_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency yielding a transactional async DB session."""
    if _active_database_url is None:
        await initialize_database()
    factory = get_async_session_factory()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


@asynccontextmanager
async def tenant_scoped_session(organization_id: str) -> AsyncIterator[AsyncSession]:
    """Yield an async session with PostgreSQL session variable set for tenant RLS."""
    if _active_database_url is None:
        await initialize_database()
    factory = get_async_session_factory()
    async with factory() as session:
        try:
            if session.bind and session.bind.dialect.name == "postgresql":
                await session.execute(
                    text("SET LOCAL app.current_organization_id = :org_id"),
                    {"org_id": str(organization_id)},
                )
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def dispose_engines() -> None:
    """Gracefully close DB connection pools and reset resolved backend state."""
    global _async_engine, _async_session_factory, _sync_engine, _sync_session_factory
    global _active_database_url, _active_sync_database_url, _active_dialect
    entries = list(_async_engines.values())
    _async_engines.clear()
    seen: set[int] = set()
    for eng, _ in entries:
        seen.add(id(eng))
        try:
            await eng.dispose()
        except Exception:
            pass
    if _async_engine is not None:
        if id(_async_engine) not in seen:
            try:
                await _async_engine.dispose()
            except Exception:
                pass
        _async_engine = None
        _async_session_factory = None
    if _sync_engine is not None:
        _sync_engine.dispose()
        _sync_engine = None
        _sync_session_factory = None
    _active_database_url = None
    _active_sync_database_url = None
    _active_dialect = "postgresql"
