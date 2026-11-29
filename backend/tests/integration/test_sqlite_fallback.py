"""Integration tests verifying automatic SQLite fallback when PostgreSQL is unavailable."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select, text

from app.core.config import get_settings
from app.db.base import utcnow
from app.db.models import Organization, User, UserSession
from app.db.session import (
    dispose_engines,
    get_active_dialect,
    get_async_session_factory,
    initialize_database,
)


@pytest.mark.asyncio
async def test_sqlite_fallback_when_postgres_unavailable(monkeypatch, tmp_path):
    db_file = tmp_path / "fallback.db"
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://invalid:invalid@127.0.0.1:59999/none")
    monkeypatch.setenv("DATABASE_SYNC_URL", "postgresql+psycopg2://invalid:invalid@127.0.0.1:59999/none")
    monkeypatch.setenv("DB_FALLBACK_TO_SQLITE", "true")
    monkeypatch.setenv("SQLITE_DATABASE_PATH", str(db_file))
    get_settings.cache_clear()

    try:
        dialect = await initialize_database(force=True)
        assert dialect == "sqlite"
        assert get_active_dialect() == "sqlite"
        assert db_file.exists()

        factory = get_async_session_factory()
        async with factory() as session:
            fk_row = (await session.execute(text("PRAGMA foreign_keys"))).scalar_one()
            assert fk_row == 1

            org = Organization(name="SQLite Fallback Org", slug="sqlite-fallback-org")
            user = User(
                email="sqlite@test.local",
                full_name="SQLite Admin",
                password_hash="hashed",
            )
            session.add_all([org, user])
            await session.flush()

            sess = UserSession(
                user_id=user.id,
                organization_id=org.id,
                refresh_token_hash="abc123",
                access_jti="jti-1",
                expires_at=utcnow() + timedelta(days=1),
            )
            session.add(sess)
            await session.commit()

        async with factory() as session:
            loaded = (
                await session.execute(
                    select(UserSession).where(UserSession.access_jti == "jti-1")
                )
            ).scalar_one()
            # UTCDateTime guarantees timezone-aware comparison works identically on SQLite
            assert loaded.expires_at.tzinfo is not None
            assert loaded.expires_at > utcnow()
    finally:
        await dispose_engines()
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_postgres_unreachable_raises_when_fallback_disabled(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://invalid:invalid@127.0.0.1:59999/none")
    monkeypatch.setenv("DATABASE_SYNC_URL", "postgresql+psycopg2://invalid:invalid@127.0.0.1:59999/none")
    monkeypatch.setenv("DB_FALLBACK_TO_SQLITE", "false")
    get_settings.cache_clear()

    try:
        with pytest.raises(Exception):
            await initialize_database(force=True)
    finally:
        await dispose_engines()
        get_settings.cache_clear()
