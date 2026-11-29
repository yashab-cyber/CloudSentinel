"""Security tests verifying zero credential leakage and hardened HTTP security headers."""

from __future__ import annotations

import json

import pytest


@pytest.mark.asyncio
async def test_no_secret_leakage_and_security_headers(api_client):
    await api_client.post(
        "/api/v1/auth/register",
        json={
            "email": "leak@sec.test",
            "password": "UltraSecretPassword!99",
            "full_name": "Leak Checker",
            "organization_name": "ZeroLeak Org",
        },
    )
    tok = (
        await api_client.post(
            "/api/v1/auth/login",
            json={"email": "leak@sec.test", "password": "UltraSecretPassword!99"},
        )
    ).json()["access_token"]
    hdr = {"Authorization": f"Bearer {tok}"}

    acct_resp = await api_client.post(
        "/api/v1/cloud-accounts",
        headers=hdr,
        json={
            "name": "Azure Cred Test",
            "provider": "azure",
            "account_identifier": "sub-1234",
            "auth_mode": "service_principal",
            "credentials": {
                "tenant_id": "t-123",
                "client_id": "c-123",
                "client_secret": "SUPER_SECRET_AZURE_VALUE_DO_NOT_LEAK",
            },
        },
    )
    assert acct_resp.status_code == 201
    acct_text = json.dumps(acct_resp.json())
    assert "SUPER_SECRET_AZURE_VALUE_DO_NOT_LEAK" not in acct_text
    assert "encrypted_payload" not in acct_text

    list_resp = await api_client.get("/api/v1/cloud-accounts", headers=hdr)
    assert "SUPER_SECRET_AZURE_VALUE_DO_NOT_LEAK" not in list_resp.text

    # Check hardened security headers on API responses
    assert list_resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert list_resp.headers.get("X-Frame-Options") == "DENY"
    assert "default-src 'self'" in (list_resp.headers.get("Content-Security-Policy") or "")
    assert "X-RateLimit-Limit" in list_resp.headers

    # Oversized payload rejected with 413
    oversized = await api_client.post(
        "/api/v1/incidents",
        headers={**hdr, "Content-Length": str(10 * 1024 * 1024)},
        content=b"{}",
    )
    assert oversized.status_code == 413
