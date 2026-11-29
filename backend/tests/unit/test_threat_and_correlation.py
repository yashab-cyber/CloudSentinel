"""Unit tests for behavioural threat monitoring and multi-stage incident correlation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.adapters.cloud.base import NormalizedCloudEvent
from app.db.models import CloudAccount, Organization
from app.engines.correlation.engine import EventCorrelationEngine
from app.engines.threat.engine import ThreatMonitoringEngine


@pytest.mark.asyncio
async def test_geo_location_alone_does_not_flag_malicious(db_session):
    org = Organization(name="Geo Org", slug="geo-org")
    db_session.add(org)
    await db_session.flush()
    acct = CloudAccount(
        organization_id=org.id,
        name="AWS Prod",
        provider="aws",
        account_identifier="111122223333",
        auth_mode="iam_role",
    )
    db_session.add(acct)
    await db_session.flush()

    now = datetime.now(timezone.utc)
    # Single normal read event from a foreign country without baseline conflict should stay non-anomalous
    ev = NormalizedCloudEvent(
        event_dedup_key="ev-geo-only-1",
        provider="aws",
        region="eu-central-1",
        event_time=now,
        event_type="AwsApiCall",
        action="DescribeInstances",
        actor_id="alice@corp.example",
        source_ip="198.51.100.12",
        geo_country="DE",
    )
    res = await ThreatMonitoringEngine().ingest_and_analyze_events(db_session, acct, [ev])
    assert len(res) == 1
    assert res[0].is_anomalous is False
    assert res[0].anomaly_score == 0.0


@pytest.mark.asyncio
async def test_multi_stage_attack_chain_correlates_into_incident(db_session):
    org = Organization(name="Corr Org", slug="corr-org")
    db_session.add(org)
    await db_session.flush()
    acct = CloudAccount(
        organization_id=org.id,
        name="AWS Core",
        provider="aws",
        account_identifier="222233334444",
        auth_mode="iam_role",
    )
    db_session.add(acct)
    await db_session.flush()

    t0 = datetime.now(timezone.utc) - timedelta(minutes=20)
    chain = [
        NormalizedCloudEvent(
            event_dedup_key="chain-1",
            provider="aws",
            region="us-east-1",
            event_time=t0,
            event_type="AwsConsoleSignIn",
            action="ConsoleLogin",
            actor_id="contractor-temp",
            source_ip="203.0.113.77",
            geo_country="US",
            geo_lat=40.7,
            geo_lon=-74.0,
        ),
        NormalizedCloudEvent(
            event_dedup_key="chain-2",
            provider="aws",
            region="us-east-1",
            event_time=t0 + timedelta(minutes=5),
            event_type="AwsApiCall",
            action="AssumeRole",
            actor_id="contractor-temp",
            resource_external_id="arn:aws:iam::222233334444:role/ProdAdmin",
            source_ip="203.0.113.78",
            geo_country="SG",
            geo_lat=1.35,
            geo_lon=103.8,
        ),
        NormalizedCloudEvent(
            event_dedup_key="chain-3",
            provider="aws",
            region="us-east-1",
            event_time=t0 + timedelta(minutes=7),
            event_type="AwsApiCall",
            action="AttachRolePolicy",
            actor_id="contractor-temp",
            resource_external_id="arn:aws:iam::222233334444:role/ProdAdmin",
            source_ip="203.0.113.78",
        ),
        NormalizedCloudEvent(
            event_dedup_key="chain-4",
            provider="aws",
            region="us-east-1",
            event_time=t0 + timedelta(minutes=10),
            event_type="AwsApiCall",
            action="GetObject",
            actor_id="contractor-temp",
            resource_external_id="arn:aws:s3:::sensitive-customer-vault",
            source_ip="203.0.113.78",
            bytes_transferred=900_000_000,
        ),
    ]
    persisted = await ThreatMonitoringEngine().ingest_and_analyze_events(db_session, acct, chain)
    assert any(e.is_anomalous for e in persisted)

    incidents = await EventCorrelationEngine().correlate_organization(db_session, org.id)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.severity == "critical"
    assert "contractor-temp" in inc.associated_identities
    assert "arn:aws:s3:::sensitive-customer-vault" in inc.affected_asset_ids

    # Running correlation again deduplicates rather than creating duplicate incidents
    incidents_2 = await EventCorrelationEngine().correlate_organization(db_session, org.id)
    assert len(incidents_2) == 1
    assert incidents_2[0].id == inc.id
