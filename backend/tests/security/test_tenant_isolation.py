"""Security tests verifying strict multi-tenant isolation across all endpoints."""

from __future__ import annotations

import pytest


async def _register_and_login(client, email: str, org_name: str) -> str:
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongTenantPassword!2026",
            "full_name": "Tenant User",
            "organization_name": org_name,
        },
    )
    assert reg.status_code == 201
    login = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "StrongTenantPassword!2026"},
    )
    assert login.status_code == 200
    return login.json()["access_token"]


@pytest.mark.asyncio
async def test_cross_tenant_resource_isolation(api_client):
    tok_a = await _register_and_login(api_client, "owner@alpha.test", "Alpha Corp")
    tok_b = await _register_and_login(api_client, "owner@beta.test", "Beta Corp")

    headers_a = {"Authorization": f"Bearer {tok_a}"}
    headers_b = {"Authorization": f"Bearer {tok_b}"}

    # Tenant A connects a cloud account and opens an incident
    acct_resp = await api_client.post(
        "/api/v1/cloud-accounts",
        headers=headers_a,
        json={
            "name": "Alpha AWS",
            "provider": "aws",
            "account_identifier": "111111111111",
            "auth_mode": "iam_role",
            "regions": ["us-east-1"],
            "credentials": {"role_arn": "arn:aws:iam::111111111111:role/ReadOnly"},
        },
    )
    assert acct_resp.status_code == 201
    acct_id = acct_resp.json()["id"]

    inc_resp = await api_client.post(
        "/api/v1/incidents",
        headers=headers_a,
        json={"title": "Alpha Secret Incident", "description": "Confidential to Alpha", "severity": "critical"},
    )
    assert inc_resp.status_code == 201
    inc_id = inc_resp.json()["id"]

    # Tenant B must NEVER list or directly fetch Tenant A's cloud account or incident
    list_b_accts = await api_client.get("/api/v1/cloud-accounts", headers=headers_b)
    assert list_b_accts.status_code == 200
    assert list_b_accts.json() == []

    get_a_acct_as_b = await api_client.get(f"/api/v1/cloud-accounts/{acct_id}", headers=headers_b)
    assert get_a_acct_as_b.status_code == 404

    get_a_inc_as_b = await api_client.get(f"/api/v1/incidents/{inc_id}", headers=headers_b)
    assert get_a_inc_as_b.status_code == 404

    search_as_b = await api_client.get("/api/v1/search?q=Alpha", headers=headers_b)
    assert search_as_b.status_code == 200
    assert search_as_b.json()["incidents"] == []
