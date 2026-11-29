"""Security tests for SSRF protection and SQL injection resilience."""

from __future__ import annotations

import pytest

from app.core.ssrf import SSRFBlockedError, validate_outbound_url


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://127.0.0.1:8000/metrics",
        "http://10.0.0.5:8080/internal",
        "http://[::1]:6379/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "file:///etc/passwd",
        "https://user:pass@hooks.example.com/webhook",
    ],
)
def test_ssrf_blocks_dangerous_urls(bad_url: str):
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url(bad_url, allow_private=False)


@pytest.mark.asyncio
async def test_api_rejects_ssrf_and_handles_sqli_safely(api_client):
    await api_client.post(
        "/api/v1/auth/register",
        json={
            "email": "sec@sqli.test",
            "password": "StrongPassword123!",
            "full_name": "Sec Tester",
            "organization_name": "SQLi Org",
        },
    )
    tok = (
        await api_client.post(
            "/api/v1/auth/login",
            json={"email": "sec@sqli.test", "password": "StrongPassword123!"},
        )
    ).json()["access_token"]
    hdr = {"Authorization": f"Bearer {tok}"}

    # Notification channel SSRF attempt blocked at API boundary
    ssrf_resp = await api_client.post(
        "/api/v1/notifications",
        headers=hdr,
        json={
            "name": "SSRF Probe",
            "channel": "webhook",
            "destination": "http://169.254.169.254/latest/meta-data/",
            "min_severity": "high",
        },
    )
    assert ssrf_resp.status_code == 400

    # SQL injection payload in search and query params safely parameterized
    sqli_resp = await api_client.get(
        "/api/v1/assets?search=' OR '1'='1'; DROP TABLE users; --",
        headers=hdr,
    )
    assert sqli_resp.status_code == 200
    assert sqli_resp.json()["items"] == []

    fts_sqli = await api_client.get(
        "/api/v1/search?q='; SELECT * FROM cloud_credentials; --",
        headers=hdr,
    )
    assert fts_sqli.status_code == 200
