"""Unit tests for multi-framework compliance assessment and certification disclaimer."""

from __future__ import annotations

import uuid

import pytest

from app.db.models import CloudAccount, CloudResource, Finding, Organization, RuleExecution, SecurityRule
from app.engines.compliance.engine import ComplianceEngine, ensure_compliance_frameworks_seeded


@pytest.mark.asyncio
async def test_compliance_assessment_real_controls_and_disclaimer(db_session):
    org = Organization(name="Comp Org", slug="comp-org")
    db_session.add(org)
    await db_session.flush()
    acct = CloudAccount(
        organization_id=org.id,
        name="AWS Comp",
        provider="aws",
        account_identifier="555566667777",
        auth_mode="iam_role",
    )
    db_session.add(acct)
    await db_session.flush()
    res = CloudResource(
        organization_id=org.id,
        cloud_account_id=acct.id,
        external_id="arn:aws:s3:::public-data",
        name="public-data",
        provider="aws",
        region="us-east-1",
        resource_type="storage_bucket",
        configuration={},
        config_hash="h1",
    )
    db_session.add(res)
    await db_session.flush()

    rule = SecurityRule(
        organization_id=None,
        rule_code="CS-AWS-S3-001",
        name="Public S3",
        description="Public S3",
        provider="aws",
        affected_resource_types=["storage_bucket"],
        risk_category="storage",
        severity="critical",
        remediation_instructions="Block public access",
    )
    db_session.add(rule)
    await db_session.flush()

    scan_id = uuid.uuid4()
    db_session.add(
        RuleExecution(
            organization_id=org.id,
            scan_id=scan_id,
            cloud_account_id=acct.id,
            resource_id=res.id,
            rule_id=rule.id,
            rule_code="CS-AWS-S3-001",
            outcome="failed",
        )
    )
    db_session.add(
        Finding(
            organization_id=org.id,
            cloud_account_id=acct.id,
            resource_id=res.id,
            rule_id=rule.id,
            rule_code="CS-AWS-S3-001",
            fingerprint="fp-comp-1",
            provider="aws",
            region="us-east-1",
            title="Public S3",
            description="Public S3",
            risk_category="storage",
            severity="critical",
            status="open",
            risk_score=90.0,
            remediation_instructions="Block public access",
        )
    )
    await db_session.flush()

    fws = await ensure_compliance_frameworks_seeded(db_session)
    assert {f.code for f in fws} == {
        "CIS", "NIST_CSF", "NIST_800_53", "ISO_27001", "SOC2", "PCI_DSS", "GDPR"
    }

    assessment = await ComplianceEngine().assess_framework(
        db_session, organization_id=org.id, framework_code="CIS"
    )
    assert assessment.failed_controls >= 1
    assert "does not constitute formal legal or regulatory certification" in assessment.disclaimer
