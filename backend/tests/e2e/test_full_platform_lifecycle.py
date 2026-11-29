"""End-to-end platform lifecycle test exercising every acceptance criterion through the HTTP API."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.adapters.cloud.base import (
    ConnectionValidationResult,
    DiscoveredAsset,
    DiscoveredRelationship,
    NormalizedCloudEvent,
    RemediationExecutionResult,
)
from app.adapters.cloud.registry import get_cloud_adapter


@pytest.mark.asyncio
async def test_full_cloudsentinel_platform_e2e_lifecycle(api_client):
    # 1. Register Organization + User
    reg = await api_client.post(
        "/api/v1/auth/register",
        json={
            "email": "ciso@e2e.test",
            "password": "EnterpriseCisoPassword!2026",
            "full_name": "CISO Lead",
            "organization_name": "E2E Global Bank",
        },
    )
    assert reg.status_code == 201
    verify_tok = reg.json()["verification_token_preview"]

    ver = await api_client.post("/api/v1/auth/verify-email", json={"token": verify_tok})
    assert ver.status_code == 200
    assert ver.json()["email_verified"] is True

    # 2. Authenticate
    login = await api_client.post(
        "/api/v1/auth/login",
        json={"email": "ciso@e2e.test", "password": "EnterpriseCisoPassword!2026"},
    )
    assert login.status_code == 200
    hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}

    # 3. Connect AWS Account securely (read_only by default)
    acct = await api_client.post(
        "/api/v1/cloud-accounts",
        headers=hdr,
        json={
            "name": "E2E AWS Production",
            "provider": "aws",
            "account_identifier": "888877776666",
            "auth_mode": "iam_role",
            "access_mode": "read_only",
            "regions": ["us-east-1"],
            "credentials": {
                "role_arn": "arn:aws:iam::888877776666:role/CloudSentinelAudit",
                "external_id": "e2e-ext-id",
            },
        },
    )
    assert acct.status_code == 201
    account_id = acct.json()["id"]

    # 4. Run full discovery + detection + threat monitoring + correlation scan via mocked AWS boundary
    aws_adapter = get_cloud_adapter("aws")
    t0 = datetime.now(timezone.utc) - timedelta(minutes=15)
    discovered_assets = [
        DiscoveredAsset(
            external_id="arn:aws:s3:::e2e-pii-datalake",
            name="e2e-pii-datalake",
            provider="aws",
            region="us-east-1",
            resource_type="storage_bucket",
            is_public=True,
            configuration={
                "bucket_name": "e2e-pii-datalake",
                "public_access_block": {"BlockPublicAcls": False},
                "encryption_enabled": False,
                "logging_enabled": False,
                "versioning_status": "Disabled",
            },
            criticality="critical",
        ),
        DiscoveredAsset(
            external_id="arn:aws:ec2:us-east-1:888877776666:security-group/sg-e2e",
            name="e2e-db-sg",
            provider="aws",
            region="us-east-1",
            resource_type="security_group",
            is_public=True,
            configuration={
                "ingress_rules": [{"protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidrs": ["0.0.0.0/0"]}]
            },
            criticality="high",
        ),
    ]
    events = [
        NormalizedCloudEvent(
            event_dedup_key="e2e-ev-1",
            provider="aws",
            region="us-east-1",
            event_time=t0,
            event_type="AwsConsoleSignIn",
            action="ConsoleLogin",
            actor_id="suspect-user",
            source_ip="198.51.100.77",
        ),
        NormalizedCloudEvent(
            event_dedup_key="e2e-ev-2",
            provider="aws",
            region="us-east-1",
            event_time=t0 + timedelta(minutes=2),
            event_type="AwsApiCall",
            action="AssumeRole",
            actor_id="suspect-user",
            resource_external_id="arn:aws:iam::888877776666:role/Admin",
            source_ip="198.51.100.77",
        ),
        NormalizedCloudEvent(
            event_dedup_key="e2e-ev-3",
            provider="aws",
            region="us-east-1",
            event_time=t0 + timedelta(minutes=4),
            event_type="AwsApiCall",
            action="GetObject",
            actor_id="suspect-user",
            resource_external_id="arn:aws:s3:::e2e-pii-datalake",
            source_ip="198.51.100.77",
            bytes_transferred=700_000_000,
        ),
    ]

    with (
        patch.object(
            aws_adapter,
            "validate_connection",
            new=AsyncMock(
                return_value=ConnectionValidationResult(
                    valid=True,
                    provider="aws",
                    account_identifier="888877776666",
                    status="connected",
                    message="OK",
                    granted_permissions=["s3:ListAllMyBuckets", "ec2:Describe*"],
                )
            ),
        ),
        patch.object(
            aws_adapter,
            "discover_resources",
            new=AsyncMock(return_value=(discovered_assets, [])),
        ),
        patch.object(
            aws_adapter,
            "collect_events",
            new=AsyncMock(return_value=events),
        ),
        patch.object(
            aws_adapter,
            "collect_provider_findings",
            new=AsyncMock(return_value=[]),
        ),
    ):
        scan_resp = await api_client.post(f"/api/v1/cloud-accounts/{account_id}/scan", headers=hdr)
        assert scan_resp.status_code == 200
        scan_data = scan_resp.json()
        assert scan_data["discovered_assets"] == 2
        assert scan_data["open_findings"] >= 4
        assert scan_data["incidents_correlated"] >= 1

    # 5. Verify Dashboard Overview reflects real persisted posture metrics
    dash = await api_client.get("/api/v1/dashboard/overview", headers=hdr)
    assert dash.status_code == 200
    assert dash.json()["total_assets"] == 2
    assert dash.json()["critical_findings"] >= 1
    assert dash.json()["active_incidents"] >= 1
    assert dash.json()["security_posture_score"] < 100.0

    # 6. Verify Incidents, AI Investigation grounded in real evidence, and Compliance assessment
    incs = (await api_client.get("/api/v1/incidents", headers=hdr)).json()
    inc_id = incs[0]["id"]
    findings = (await api_client.get("/api/v1/findings?severity=critical", headers=hdr)).json()["items"]
    s3_finding = next(f for f in findings if f["rule_code"] == "CS-AWS-S3-001")

    inv = await api_client.post(
        "/api/v1/investigations",
        headers=hdr,
        json={
            "question": "Why is this S3 bucket vulnerable and what incident activity occurred?",
            "incident_id": inc_id,
            "finding_id": s3_finding["id"],
        },
    )
    assert inv.status_code == 201
    inv_data = inv.json()
    assert len(inv_data["confirmed_observations"]) >= 2
    assert any(c["id"] == s3_finding["id"] for c in inv_data["citations"])

    comp = await api_client.post(
        "/api/v1/compliance/assess",
        headers=hdr,
        json={"framework_code": "CIS"},
    )
    assert comp.status_code == 201
    assert comp.json()["failed_controls"] >= 1

    # 7. Propose -> Approve -> Dry-Run Remediation
    prop = await api_client.post(
        "/api/v1/remediations",
        headers=hdr,
        json={
            "cloud_account_id": account_id,
            "resource_id": s3_finding["resource_id"],
            "finding_id": s3_finding["id"],
            "action_type": "s3_block_public_access",
            "dry_run": True,
        },
    )
    assert prop.status_code == 201
    rem_id = prop.json()["id"]

    app_r = await api_client.post(
        f"/api/v1/remediations/{rem_id}/approve",
        headers=hdr,
        json={"decision": "approved", "justification": "Block public S3 exposure"},
    )
    assert app_r.status_code == 200

    dry_r = await api_client.post(
        f"/api/v1/remediations/{rem_id}/execute",
        headers=hdr,
        json={"dry_run": True},
    )
    assert dry_r.status_code == 200
    assert dry_r.json()["status"] == "dry_run_completed"

    # 8. Generate and download real PDF posture report + inspect Audit Trail
    rep = await api_client.post(
        "/api/v1/reports",
        headers=hdr,
        json={"report_type": "posture", "title": "E2E Executive Posture", "format": "pdf"},
    )
    assert rep.status_code == 201
    dl = await api_client.get(f"/api/v1/reports/{rep.json()['id']}/download", headers=hdr)
    assert dl.status_code == 200
    assert dl.content.startswith(b"%PDF-")

    audit = await api_client.get("/api/v1/audit-logs", headers=hdr)
    assert audit.status_code == 200
    assert len(audit.json()) >= 5
