"""Integration tests for Celery background tasks and retention cleanup."""

from __future__ import annotations

from datetime import timedelta

import pytest

from app.db.base import utcnow
from app.db.models import CloudAccount, CloudEvent, Organization, OrganizationSettings
from app.workers.tasks import _enforce_retention_async


@pytest.mark.asyncio
async def test_retention_policy_prunes_expired_events(db_session, monkeypatch):
    org = Organization(name="Retention Org", slug="retention-org")
    db_session.add(org)
    await db_session.flush()
    db_session.add(OrganizationSettings(organization_id=org.id, retention_events_days=30))
    acct = CloudAccount(
        organization_id=org.id,
        name="AWS",
        provider="aws",
        account_identifier="121212121212",
        auth_mode="iam_role",
    )
    db_session.add(acct)
    await db_session.flush()

    db_session.add(
        CloudEvent(
            organization_id=org.id,
            cloud_account_id=acct.id,
            event_dedup_key="old-ev",
            provider="aws",
            region="us-east-1",
            event_time=utcnow() - timedelta(days=45),
            event_type="AwsApiCall",
            action="DescribeBuckets",
            actor_id="old-user",
        )
    )
    db_session.add(
        CloudEvent(
            organization_id=org.id,
            cloud_account_id=acct.id,
            event_dedup_key="fresh-ev",
            provider="aws",
            region="us-east-1",
            event_time=utcnow() - timedelta(days=2),
            event_type="AwsApiCall",
            action="DescribeBuckets",
            actor_id="fresh-user",
        )
    )
    await db_session.commit()

    # Point worker session factory to test DB
    from sqlalchemy.ext.asyncio import async_sessionmaker

    test_factory = async_sessionmaker(bind=db_session.bind, expire_on_commit=False)
    monkeypatch.setattr("app.workers.tasks.get_async_session_factory", lambda: test_factory)

    deleted = await _enforce_retention_async()
    assert deleted["events"] >= 1
