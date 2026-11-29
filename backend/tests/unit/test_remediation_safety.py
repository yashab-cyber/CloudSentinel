"""Unit tests for remediation safety guardrails, approval gates, dry-run, and dual control."""

from __future__ import annotations

import pytest

from app.core.security import EnvelopeCrypto, hash_password
from app.db.models import CloudAccount, CloudCredential, CloudResource, Organization, OrganizationSettings, User
from app.engines.remediation.engine import RemediationEngine, RemediationPolicyError


@pytest.mark.asyncio
async def test_remediation_readonly_guardrail_and_dry_run(db_session):
    org = Organization(name="Rem Org", slug="rem-org")
    db_session.add(org)
    await db_session.flush()
    db_session.add(OrganizationSettings(organization_id=org.id, allow_write_remediation=False))

    requester = User(email="analyst@rem.test", full_name="Analyst", password_hash=hash_password("StrongPass123!"))
    approver = User(email="admin@rem.test", full_name="Admin", password_hash=hash_password("StrongPass123!"))
    db_session.add_all([requester, approver])
    await db_session.flush()

    acct = CloudAccount(
        organization_id=org.id,
        name="AWS RO",
        provider="aws",
        account_identifier="444455556666",
        auth_mode="iam_role",
        access_mode="read_only",
    )
    db_session.add(acct)
    await db_session.flush()
    db_session.add(
        CloudCredential(
            organization_id=org.id,
            cloud_account_id=acct.id,
            credential_type="iam_role",
            encrypted_payload=EnvelopeCrypto().encrypt_json(
                {"auth_mode": "iam_role", "role_arn": "arn:aws:iam::444455556666:role/Scanner"},
                aad=str(org.id),
            ),
        )
    )
    res = CloudResource(
        organization_id=org.id,
        cloud_account_id=acct.id,
        external_id="arn:aws:s3:::test-bucket",
        name="test-bucket",
        provider="aws",
        region="us-east-1",
        resource_type="storage_bucket",
        configuration={"public_access_block": {}},
        config_hash="hash1",
        is_public=True,
    )
    db_session.add(res)
    await db_session.flush()

    engine = RemediationEngine()
    action = await engine.propose(
        db_session,
        organization_id=org.id,
        cloud_account=acct,
        resource=res,
        action_type="s3_block_public_access",
        requested_by=requester,
        dry_run=True,
    )

    # Cannot execute before explicit approval
    with pytest.raises(RemediationPolicyError, match="approved"):
        await engine.execute(db_session, action=action, executor=approver, dry_run=True)

    # Approve and verify dry-run completes safely
    await engine.approve(
        db_session,
        action=action,
        approver=approver,
        decision="approved",
        justification="Validated public access block change.",
    )
    # Live execution must still be blocked by read-only policy!
    with pytest.raises(RemediationPolicyError, match="read-only"):
        await engine.execute(db_session, action=action, executor=approver, dry_run=False)

    done = await engine.execute(db_session, action=action, executor=approver, dry_run=True)
    assert done.status == "dry_run_completed"
    assert done.provider_confirmation["dry_run"] is True
    assert done.provider_confirmation["confirmed_by_provider"] is False
