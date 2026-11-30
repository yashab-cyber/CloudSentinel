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
                refresh_jti_hash="abc123",
                expires_at=utcnow() + timedelta(days=1),
            )
            session.add(sess)
            await session.commit()

        async with factory() as session:
            loaded = (
                await session.execute(
                    select(UserSession).where(UserSession.refresh_jti_hash == "abc123")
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


@pytest.mark.asyncio
async def test_eager_worker_task_inside_running_event_loop_on_sqlite(monkeypatch, tmp_path):
    """Verify Celery tasks invoked eagerly inside FastAPI's running event loop work with SQLite."""
    from app.workers.tasks import enforce_retention_policies

    db_file = tmp_path / "worker_loop.db"
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://invalid:invalid@127.0.0.1:59999/none")
    monkeypatch.setenv("DATABASE_SYNC_URL", "postgresql+psycopg2://invalid:invalid@127.0.0.1:59999/none")
    monkeypatch.setenv("DB_FALLBACK_TO_SQLITE", "true")
    monkeypatch.setenv("SQLITE_DATABASE_PATH", str(db_file))
    monkeypatch.setenv("CELERY_TASK_ALWAYS_EAGER", "true")
    get_settings.cache_clear()

    try:
        dialect = await initialize_database(force=True)
        assert dialect == "sqlite"
        res = enforce_retention_policies.delay()
        counts = res.get(timeout=15)
        assert counts == {"events": 0, "snapshots": 0, "audit_logs": 0}
    finally:
        await dispose_engines()
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_async_scan_without_redis_uses_background_fallback(api_client, monkeypatch):
    """Verify async_mode=true scan falls back cleanly when Redis is unavailable without locking SQLite."""
    monkeypatch.setenv("CELERY_TASK_ALWAYS_EAGER", "false")
    monkeypatch.setenv("CELERY_BROKER_URL", "redis://127.0.0.1:59998/0")
    monkeypatch.setenv("CELERY_RESULT_BACKEND", "redis://127.0.0.1:59998/0")
    get_settings.cache_clear()

    try:
        reg = await api_client.post(
            "/api/v1/auth/register",
            json={
                "email": "bgfallback@sqlite.test",
                "password": "StrongBgPassword123!",
                "full_name": "BG Owner",
                "organization_name": "BG Fallback Org",
            },
        )
        assert reg.status_code == 201
        login = await api_client.post(
            "/api/v1/auth/login",
            json={"email": "bgfallback@sqlite.test", "password": "StrongBgPassword123!"},
        )
        assert login.status_code == 200
        hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}

        acct = await api_client.post(
            "/api/v1/cloud-accounts",
            headers=hdr,
            json={
                "name": "BG AWS",
                "provider": "aws",
                "account_identifier": "123456789012",
                "auth_mode": "iam_role",
                "access_mode": "read_only",
                "regions": ["us-east-1"],
                "credentials": {"role_arn": "arn:aws:iam::123456789012:role/R"},
            },
        )
        assert acct.status_code == 201
        acct_id = acct.json()["id"]

        queued = await api_client.post(
            f"/api/v1/cloud-accounts/{acct_id}/scan?async_mode=true",
            headers=hdr,
        )
        assert queued.status_code == 200
        body = queued.json()
        assert body["status"] == "queued"
        assert body["task_id"].startswith("local-bg-")

        # Immediate write request must not deadlock with SQLite background task
        patch_resp = await api_client.patch(
            "/api/v1/settings",
            headers=hdr,
            json={"retention_events_days": 45},
        )
        assert patch_resp.status_code == 200
    finally:
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_scan_validation_failure_does_not_autoretry_and_preserves_status(monkeypatch, tmp_path):
    """Permanent credential validation failures must fail fast without 3x Celery retries or status clobber."""
    from unittest.mock import AsyncMock

    from sqlalchemy import select as sa_select

    from app.adapters.cloud.base import ConnectionValidationResult
    from app.core.security import EnvelopeCrypto
    from app.db.models import CloudAccount, CloudCredential, Organization
    from app.db.session import get_async_session_factory
    from app.services.scan_orchestrator import CloudScanValidationError
    from app.workers.celery_app import celery_app
    from app.workers.tasks import run_cloud_account_scan

    db_file = tmp_path / "validation_fail.db"
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://invalid:invalid@127.0.0.1:59999/none")
    monkeypatch.setenv("DATABASE_SYNC_URL", "postgresql+psycopg2://invalid:invalid@127.0.0.1:59999/none")
    monkeypatch.setenv("DB_FALLBACK_TO_SQLITE", "true")
    monkeypatch.setenv("SQLITE_DATABASE_PATH", str(db_file))
    get_settings.cache_clear()

    prev_eager = celery_app.conf.task_always_eager
    celery_app.conf.task_always_eager = True
    try:
        await initialize_database(force=True)
        factory = get_async_session_factory()
        async with factory() as db:
            org = Organization(name="ValFail Org", slug="valfail-org")
            db.add(org)
            await db.flush()
            acct = CloudAccount(
                organization_id=org.id,
                name="Bad Creds AWS",
                provider="aws",
                account_identifier="123456789012",
                auth_mode="iam_role",
                access_mode="read_only",
                regions=["us-east-1"],
                status="pending",
            )
            db.add(acct)
            await db.flush()
            db.add(
                CloudCredential(
                    organization_id=org.id,
                    cloud_account_id=acct.id,
                    credential_type="iam_role",
                    key_version="v1",
                    encrypted_payload=EnvelopeCrypto().encrypt_json(
                        {"role_arn": "arn:aws:iam::123456789012:role/Bad"},
                        aad=str(org.id),
                    ),
                )
            )
            await db.commit()
            acct_id = str(acct.id)

        validate_mock = AsyncMock(
            return_value=ConnectionValidationResult(
                valid=False,
                provider="aws",
                account_identifier="123456789012",
                status="invalid_credentials",
                message="Invalid STS role credentials",
            )
        )
        monkeypatch.setattr(
            "app.adapters.cloud.aws.AWSCloudAdapter.validate_connection",
            validate_mock,
        )

        result = run_cloud_account_scan.apply_async(args=[acct_id])
        assert result.failed()
        assert isinstance(result.result, CloudScanValidationError)
        # Must NOT retry 3x via autoretry_for
        assert validate_mock.await_count == 1

        async with factory() as db:
            refreshed = (
                await db.execute(sa_select(CloudAccount).where(CloudAccount.id == acct.id))
            ).scalar_one()
            assert refreshed.status == "invalid_credentials"
            assert "Invalid STS role credentials" in (refreshed.health_message or "")
    finally:
        celery_app.conf.task_always_eager = prev_eager
        await dispose_engines()
        get_settings.cache_clear()
