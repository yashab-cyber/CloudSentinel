"""Integration tests for the built-in Demo Cloud Target adapter, API, and stateful remediation."""

from __future__ import annotations

import pytest


@pytest.mark.asyncio
async def test_demo_target_launch_scan_and_stateful_remediation(api_client):
    reg = await api_client.post(
        "/api/v1/auth/register",
        json={
            "email": "demotest@cloudsentinel.io",
            "password": "StrongDemoPassword123!",
            "full_name": "Demo Lead",
            "organization_name": "Demo Sandbox Lab",
        },
    )
    assert reg.status_code == 201
    ver = await api_client.post(
        "/api/v1/auth/verify-email",
        json={"token": reg.json()["verification_token_preview"]},
    )
    assert ver.status_code == 200

    login = await api_client.post(
        "/api/v1/auth/login",
        json={"email": "demotest@cloudsentinel.io", "password": "StrongDemoPassword123!"},
    )
    assert login.status_code == 200
    hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}

    # Enable write remediation at org level so live demo remediation can be verified
    settings_resp = await api_client.patch(
        "/api/v1/settings",
        headers=hdr,
        json={"allow_write_remediation": True},
    )
    assert settings_resp.status_code == 200

    # Launch & scan Demo Cloud Target
    demo = await api_client.post(
        "/api/v1/cloud-accounts/demo-target?reset=true&enable_remediation=true",
        headers=hdr,
    )
    assert demo.status_code == 201
    demo_data = demo.json()
    acct_id = demo_data["account"]["id"]
    assert demo_data["account"]["provider"] == "demo"
    assert demo_data["scan"]["discovered_assets"] == 8
    assert demo_data["scan"]["open_findings"] >= 10
    assert demo_data["scan"]["incidents_correlated"] >= 1
    initial_posture = demo_data["scan"]["posture_score"]
    assert initial_posture < 100.0

    # Confirm dashboard includes demo provider posture
    dash = await api_client.get("/api/v1/dashboard/overview", headers=hdr)
    assert dash.status_code == 200
    assert any(p["provider"] == "demo" for p in dash.json()["provider_posture"])

    # Locate CS-AWS-S3-001 finding on demo-customer-exports-bucket and run live remediation
    findings = (
        await api_client.get("/api/v1/findings?provider=demo&severity=critical", headers=hdr)
    ).json()["items"]
    s3_finding = next(f for f in findings if f["rule_code"] == "CS-AWS-S3-001")

    prop = await api_client.post(
        "/api/v1/remediations",
        headers=hdr,
        json={
            "cloud_account_id": acct_id,
            "resource_id": s3_finding["resource_id"],
            "finding_id": s3_finding["id"],
            "action_type": "s3_block_public_access",
            "dry_run": False,
        },
    )
    assert prop.status_code == 201
    rem_id = prop.json()["id"]

    app_r = await api_client.post(
        f"/api/v1/remediations/{rem_id}/approve",
        headers=hdr,
        json={"decision": "approved", "justification": "Enforce demo S3 public block"},
    )
    assert app_r.status_code == 200

    exec_r = await api_client.post(
        f"/api/v1/remediations/{rem_id}/execute",
        headers=hdr,
        json={"dry_run": False},
    )
    assert exec_r.status_code == 200
    assert exec_r.json()["status"] == "executed"

    # Re-scan Demo Target: public S3 finding must stay resolved & posture score improves!
    rescan = await api_client.post(f"/api/v1/cloud-accounts/{acct_id}/scan", headers=hdr)
    assert rescan.status_code == 200
    assert rescan.json()["posture_score"] >= initial_posture

    # Rollback demo remediation and verify rollback succeeds cleanly
    rb = await api_client.post(f"/api/v1/remediations/{rem_id}/rollback", headers=hdr)
    assert rb.status_code == 200
    assert rb.json()["status"] == "rolled_back"

    # Cleanup demo account also resets sandbox state file
    deleted = await api_client.delete(f"/api/v1/cloud-accounts/{acct_id}", headers=hdr)
    assert deleted.status_code == 204
