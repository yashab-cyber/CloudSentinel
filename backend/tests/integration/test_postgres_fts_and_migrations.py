"""Integration tests for incremental asset discovery, snapshot diffing, and PostgreSQL FTS search."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.adapters.cloud.base import DiscoveredAsset, DiscoveredRelationship
from app.db.models import CloudAccount, CloudEvent, Organization
from app.engines.discovery.service import AssetDiscoveryEngine
from app.services.search_service import UnifiedSearchService


@pytest.mark.asyncio
async def test_incremental_discovery_snapshots_and_search(db_session):
    org = Organization(name="Discovery Org", slug="disc-org")
    db_session.add(org)
    await db_session.flush()

    acct = CloudAccount(
        organization_id=org.id,
        name="AWS Prod",
        provider="aws",
        account_identifier="999988887777",
        auth_mode="iam_role",
    )
    db_session.add(acct)
    await db_session.flush()

    engine = AssetDiscoveryEngine()
    initial = [
        DiscoveredAsset(
            external_id="arn:aws:ec2:us-east-1:999988887777:instance/i-111",
            name="web-prod-01",
            provider="aws",
            region="us-east-1",
            resource_type="vm",
            configuration={"imdsv2_required": False, "public_ip": "198.51.100.10"},
            is_public=True,
        ),
        DiscoveredAsset(
            external_id="arn:aws:ec2:us-east-1:999988887777:security-group/sg-111",
            name="web-sg",
            provider="aws",
            region="us-east-1",
            resource_type="security_group",
            configuration={"ingress_rules": [{"from_port": 22, "to_port": 22, "cidrs": ["0.0.0.0/0"]}]},
            is_public=True,
        ),
    ]
    rels = [
        DiscoveredRelationship(
            source_external_id="arn:aws:ec2:us-east-1:999988887777:instance/i-111",
            target_external_id="arn:aws:ec2:us-east-1:999988887777:security-group/sg-111",
            relationship_type="PROTECTED_BY",
        )
    ]

    s1 = await engine.sync_assets(db_session, acct, initial, rels)
    assert s1.created_count == 2
    assert s1.relationships_count == 1

    # Second run with identical config produces unchanged_count=2 (incremental!)
    s2 = await engine.sync_assets(db_session, acct, initial, rels)
    assert s2.unchanged_count == 2
    assert s2.updated_count == 0

    # Third run with modified config triggers snapshot update
    updated = [
        DiscoveredAsset(
            external_id="arn:aws:ec2:us-east-1:999988887777:instance/i-111",
            name="web-prod-01",
            provider="aws",
            region="us-east-1",
            resource_type="vm",
            configuration={"imdsv2_required": True, "public_ip": "198.51.100.10"},
            is_public=True,
        ),
        initial[1],
    ]
    s3 = await engine.sync_assets(db_session, acct, updated, rels)
    assert s3.updated_count == 1

    db_session.add(
        CloudEvent(
            organization_id=org.id,
            cloud_account_id=acct.id,
            event_dedup_key="fts-ev-1",
            provider="aws",
            region="us-east-1",
            event_time=datetime.now(timezone.utc),
            event_type="AwsApiCall",
            action="ModifyInstanceMetadataOptions",
            actor_id="secops-admin",
            source_ip="203.0.113.99",
        )
    )
    await db_session.flush()

    search_res = await UnifiedSearchService().search(
        db_session, organization_id=org.id, query="web-prod-01"
    )
    assert len(search_res["resources"]) == 1

    ip_res = await UnifiedSearchService().search(
        db_session, organization_id=org.id, source_ip="203.0.113.99"
    )
    assert len(ip_res["events"]) == 1
