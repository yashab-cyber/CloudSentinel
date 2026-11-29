"""Async and sync SQLAlchemy database engines and session factories."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import create_engine, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings

_async_engine: AsyncEngine | None = None
_async_session_factory: async_sessionmaker[AsyncSession] | None = None
_sync_engine = None
_sync_session_factory: sessionmaker[Session] | None = None


def get_async_engine() -> AsyncEngine:
    global _async_engine
    if _async_engine is None:
        cfg = get_settings()
        kwargs: dict = {"echo": cfg.db_echo, "pool_pre_ping": True}
        if not cfg.database_url.startswith("sqlite"):
            kwargs["pool_size"] = cfg.db_pool_size
            kwargs["max_overflow"] = cfg.db_max_overflow
        _async_engine = create_async_engine(cfg.database_url, **kwargs)
    return _async_engine


def get_async_session_factory() -> async_sessionmaker[AsyncSession]:
    global _async_session_factory
    if _async_session_factory is None:
        _async_session_factory = async_sessionmaker(
            bind=get_async_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _async_session_factory


def get_sync_engine():
    global _sync_engine
    if _sync_engine is None:
        cfg = get_settings()
        _sync_engine = create_engine(cfg.database_sync_url, pool_pre_ping=True)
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
    """Gracefully close DB connection pools during shutdown."""
    global _async_engine, _async_session_factory, _sync_engine, _sync_session_factory
    if _async_engine is not None:
        await _async_engine.dispose()
        _async_engine = None
        _async_session_factory = None
    if _sync_engine is not None:
        _sync_engine.dispose()
        _sync_engine = None
        _sync_session_factory = None
