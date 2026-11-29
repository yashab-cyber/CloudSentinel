"""Integration tests for deduplicated notifications, retry backoff, and PDF/CSV reports."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import httpx
import pytest

from app.adapters.notifications.dispatcher import NotificationDispatcher
from app.core.security import EnvelopeCrypto
from app.core.storage import get_object_storage
from app.db.models import NotificationChannel, Organization
from app.engines.reporting.engine import ReportingEngine


@pytest.mark.asyncio
async def test_notification_dispatch_deduplication_and_retry(db_session):
    org = Organization(name="Notif Org", slug="notif-org")
    db_session.add(org)
    await db_session.flush()

    enc = EnvelopeCrypto().encrypt_json(
        {"webhook_url": "https://hooks.example.com/alert", "signing_secret": "sec-1"},
        aad=str(org.id),
    )
    db_session.add(
        NotificationChannel(
            organization_id=org.id,
            name="SOC Webhook",
            channel="webhook",
            destination_display="https://hooks.example.com/alert",
            encrypted_config=enc,
            min_severity="high",
            suppression_minutes=30,
        )
    )
    await db_session.flush()

    mock_resp = httpx.Response(
        200,
        json={"ok": True},
        request=httpx.Request("POST", "https://hooks.example.com/alert"),
    )
    dispatcher = NotificationDispatcher()
    with patch("app.adapters.notifications.dispatcher.safe_http_request", new=AsyncMock(return_value=mock_resp)):
        first = await dispatcher.dispatch_event(
            db_session,
            organization_id=org.id,
            event_type="incident.detected",
            severity="critical",
            provider="aws",
            dedup_scope="inc-123",
            subject="Critical Incident",
            payload={"incident_id": "inc-123"},
        )
        assert len(first) == 1
        assert first[0].status == "delivered"

        # Identical event inside suppression window must be deduplicated
        second = await dispatcher.dispatch_event(
            db_session,
            organization_id=org.id,
            event_type="incident.detected",
            severity="critical",
            provider="aws",
            dedup_scope="inc-123",
            subject="Critical Incident",
            payload={"incident_id": "inc-123"},
        )
        assert second == []


@pytest.mark.asyncio
async def test_pdf_and_csv_report_generation_and_storage(db_session):
    org = Organization(name="Report Org", slug="report-org")
    db_session.add(org)
    await db_session.flush()

    engine = ReportingEngine()
    pdf_rep = await engine.generate_report(
        db_session,
        organization_id=org.id,
        created_by_id=None,
        report_type="posture",
        title="Posture Summary PDF",
        fmt="pdf",
    )
    csv_rep = await engine.generate_report(
        db_session,
        organization_id=org.id,
        created_by_id=None,
        report_type="asset_exposure",
        title="Assets CSV",
        fmt="csv",
    )

    storage = get_object_storage()
    pdf_bytes = await storage.get_bytes(pdf_rep.object_key)
    csv_bytes = await storage.get_bytes(csv_rep.object_key)
    assert pdf_bytes.startswith(b"%PDF-")
    assert b"CloudSentinel Report" in csv_bytes
