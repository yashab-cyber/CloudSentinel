"""Integration tests verifying native SQLite storage, WAL pragmas, and built-in async jobs."""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select as sa_select, text

from app.adapters.cloud.base import ConnectionValidationResult
from app.core.config import get_settings
from app.core.security import EnvelopeCrypto
from app.db.base import utcnow
from app.db.models import CloudAccount, CloudCredential, Organization, User, UserSession
from app.db.session import (
    dispose_engines,
    get_active_dialect,
    get_async_session_factory,
    initialize_database,
)
from app.services.scan_orchestrator import CloudScanValidationError
from app.workers.tasks import run_cloud_account_scan_async


@pytest.mark.asyncio
async def test_native_sqlite_pragmas_and_utcdatetime(monkeypatch, tmp_path):
    db_file = tmp_path / "cloudsentinel_native.db"
    monkeypatch.setenv("SQLITE_DATABASE_PATH", str(db_file))
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file}")
    monkeypatch.setenv("DATABASE_SYNC_URL", f"sqlite:///{db_file}")
    get_settings.cache_clear()

    try:
        dialect = await initialize_database(force=True)
        assert dialect == "sqlite"
        assert get_active_dialect() == "sqlite"
        assert db_file.exists()

        factory = get_async_session_factory()
        async with factory() as session:
            fk_on = (await session.execute(text("PRAGMA foreign_keys"))).scalar_one()
            journal = (await session.execute(text("PRAGMA journal_mode"))).scalar_one()
            assert fk_on == 1
            assert str(journal).lower() == "wal"

            org = Organization(name="SQLite Org", slug="sqlite-org")
            user = User(
                email="pragmas@sqlite.test",
                full_name="SQLite User",
                password_hash="hashed-placeholder",
            )
            session.add_all([org, user])
            await session.flush()
            sess = UserSession(
                user_id=user.id,
                organization_id=org.id,
                refresh_jti_hash="sqlite-jti-1",
                expires_at=utcnow() + timedelta(days=1),
            )
            session.add(sess)
            await session.commit()

            loaded = (
                await session.execute(
                    sa_select(UserSession).where(UserSession.refresh_jti_hash == "sqlite-jti-1")
                )
            ).scalar_one()
            assert loaded.expires_at.tzinfo is not None
            assert loaded.expires_at > utcnow()
    finally:
        await dispose_engines()
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_postgres_url_rejected_in_sqlite_only_mode(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://user:pass@127.0.0.1:5432/db")
    get_settings.cache_clear()
    try:
        with pytest.raises(ValueError, match="Only SQLite database URLs are supported"):
            await initialize_database(force=True)
    finally:
        await dispose_engines()
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_async_scan_background_task_without_write_lock(api_client, monkeypatch):
    """Verify async_mode=true dispatches to FastAPI BackgroundTasks without locking SQLite."""
    reg = await api_client.post(
        "/api/v1/auth/register",
        json={
            "email": "bgowner@sqlite.test",
            "password": "StrongBgPassword123!",
            "full_name": "BG Owner",
            "organization_name": "BG Fallback Org",
        },
    )
    assert reg.status_code == 201
    login = await api_client.post(
        "/api/v1/auth/login",
        json={"email": "bgowner@sqlite.test", "password": "StrongBgPassword123!"},
    )
    assert login.status_code == 200
    hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}

    acct = await api_client.post(
        "/api/v1/cloud-accounts",
        headers=hdr,
        json={
            "name": "Demo BG",
            "provider": "demo",
            "account_identifier": "demo-bg-test",
            "auth_mode": "demo_sandbox",
            "access_mode": "read_only",
            "regions": ["us-east-1"],
            "credentials": {"sandbox": True},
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
    assert body["task_id"].startswith("bg-")

    # Immediate write request must not deadlock with background task
    patch_resp = await api_client.patch(
        "/api/v1/settings",
        headers=hdr,
        json={"retention_events_days": 45},
    )
    assert patch_resp.status_code == 200


@pytest.mark.asyncio
async def test_scan_validation_failure_does_not_retry_and_preserves_status(monkeypatch, tmp_path):
    """Permanent credential validation failures must fail fast and preserve val.status."""
    db_file = tmp_path / "validation_fail.db"
    monkeypatch.setenv("SQLITE_DATABASE_PATH", str(db_file))
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file}")
    monkeypatch.setenv("DATABASE_SYNC_URL", f"sqlite:///{db_file}")
    get_settings.cache_clear()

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

        with pytest.raises(CloudScanValidationError):
            await run_cloud_account_scan_async(acct_id, max_retries=3, base_backoff_seconds=0.01)

        assert validate_mock.await_count == 1

        async with factory() as db:
            refreshed = (
                await db.execute(sa_select(CloudAccount).where(CloudAccount.id == acct.id))
            ).scalar_one()
            assert refreshed.status == "invalid_credentials"
            assert "Invalid STS role credentials" in (refreshed.health_message or "")
    finally:
        await dispose_engines()
        get_settings.cache_clear()
