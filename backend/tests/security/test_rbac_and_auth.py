"""Security tests for backend RBAC enforcement, session revocation, token replay, and MFA."""

from __future__ import annotations

import pytest

from app.core.security import generate_current_totp


@pytest.mark.asyncio
async def test_rbac_enforcement_and_session_security(api_client):
    await api_client.post(
        "/api/v1/auth/register",
        json={
            "email": "owner@rbac.test",
            "password": "OwnerPassword123!",
            "full_name": "Owner",
            "organization_name": "RBAC Corp",
        },
    )
    owner_login = (
        await api_client.post(
            "/api/v1/auth/login",
            json={"email": "owner@rbac.test", "password": "OwnerPassword123!"},
        )
    ).json()
    owner_hdr = {"Authorization": f"Bearer {owner_login['access_token']}"}

    # Invite a Viewer and an Auditor
    for email, role in [("viewer@rbac.test", "Viewer"), ("auditor@rbac.test", "Auditor")]:
        r = await api_client.post(
            "/api/v1/organizations/members",
            headers=owner_hdr,
            json={
                "email": email,
                "full_name": role,
                "password": "MemberPassword123!",
                "role_name": role,
            },
        )
        assert r.status_code == 201

    viewer_tok = (
        await api_client.post(
            "/api/v1/auth/login",
            json={"email": "viewer@rbac.test", "password": "MemberPassword123!"},
        )
    ).json()["access_token"]
    viewer_hdr = {"Authorization": f"Bearer {viewer_tok}"}

    # Viewer MUST be blocked from creating cloud accounts, incidents, or viewing audit logs
    assert (
        await api_client.post(
            "/api/v1/cloud-accounts",
            headers=viewer_hdr,
            json={
                "name": "Unauthorized",
                "provider": "aws",
                "account_identifier": "123456789012",
                "auth_mode": "iam_role",
                "credentials": {"role_arn": "arn:aws:iam::123456789012:role/R"},
            },
        )
    ).status_code == 403
    assert (await api_client.get("/api/v1/audit-logs", headers=viewer_hdr)).status_code == 403

    # Auditor CAN read audit logs, CANNOT create incidents
    auditor_tok = (
        await api_client.post(
            "/api/v1/auth/login",
            json={"email": "auditor@rbac.test", "password": "MemberPassword123!"},
        )
    ).json()["access_token"]
    auditor_hdr = {"Authorization": f"Bearer {auditor_tok}"}
    assert (await api_client.get("/api/v1/audit-logs", headers=auditor_hdr)).status_code == 200
    assert (
        await api_client.post(
            "/api/v1/incidents",
            headers=auditor_hdr,
            json={"title": "Test", "description": "Test desc", "severity": "low"},
        )
    ).status_code == 403

    # Refresh token rotation & replay detection
    refresh_1 = owner_login["refresh_token"]
    ref_resp = await api_client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_1})
    assert ref_resp.status_code == 200
    # Replaying the rotated-out refresh_1 must fail and revoke the session
    replay_resp = await api_client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_1})
    assert replay_resp.status_code == 401
    # Previously issued access token in revoked session must now be rejected
    assert (await api_client.get("/api/v1/auth/me", headers=owner_hdr)).status_code == 401


@pytest.mark.asyncio
async def test_totp_mfa_enrollment_and_login_challenge(api_client):
    await api_client.post(
        "/api/v1/auth/register",
        json={
            "email": "mfa@sec.test",
            "password": "MfaPassword123!",
            "full_name": "MFA Admin",
            "organization_name": "MFA Org",
        },
    )
    tok = (
        await api_client.post(
            "/api/v1/auth/login",
            json={"email": "mfa@sec.test", "password": "MfaPassword123!"},
        )
    ).json()["access_token"]
    hdr = {"Authorization": f"Bearer {tok}"}

    setup = (await api_client.post("/api/v1/auth/mfa/setup", headers=hdr)).json()
    code = generate_current_totp(setup["secret"])
    enable = await api_client.post("/api/v1/auth/mfa/enable", headers=hdr, json={"code": code})
    assert enable.status_code == 200

    # Login without MFA code must be rejected with 403 + X-MFA-Required header
    no_mfa = await api_client.post(
        "/api/v1/auth/login",
        json={"email": "mfa@sec.test", "password": "MfaPassword123!"},
    )
    assert no_mfa.status_code == 403
    assert no_mfa.headers.get("X-MFA-Required") == "true"

    # Login with valid TOTP succeeds
    with_mfa = await api_client.post(
        "/api/v1/auth/login",
        json={
            "email": "mfa@sec.test",
            "password": "MfaPassword123!",
            "mfa_code": generate_current_totp(setup["secret"]),
        },
    )
    assert with_mfa.status_code == 200
