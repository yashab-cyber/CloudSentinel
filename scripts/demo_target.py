#!/usr/bin/env python3
"""Seed a complete interactive Demo Cloud Target environment in SQLite for live demonstrations."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


async def seed_demo_environment(
    *,
    email: str = "demo@cloudsentinel.io",
    password: str = "DemoCloudSentinel!2026",
    full_name: str = "Demo Security Lead",
    organization_name: str = "CloudSentinel Demo Org",
    reset: bool = False,
    enable_remediation: bool = True,
) -> dict[str, object]:
    from sqlalchemy import select

    from app.adapters.cloud.demo import DemoCloudAdapter
    from app.core.config import get_settings
    from app.core.security import EnvelopeCrypto
    from app.db.models import (
        CloudAccount,
        CloudCredential,
        Organization,
        OrganizationSettings,
        ThreatFeed,
        ThreatIndicator,
        User,
    )
    from app.db.session import dispose_engines, get_async_session_factory, initialize_database
    from app.engines.ai.engine import AIInvestigationEngine
    from app.engines.compliance.engine import ComplianceEngine
    from app.engines.reporting.engine import ReportingEngine
    from app.services.auth_service import AuthService
    from app.services.scan_orchestrator import ScanOrchestrator

    await initialize_database(force=True)
    factory = get_async_session_factory()
    try:
        async with factory() as db:
            user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
            if user is None:
                user, org, verify_tok = await AuthService().register_organization_user(
                    db,
                    email=email,
                    password=password,
                    full_name=full_name,
                    organization_name=organization_name,
                )
                await AuthService().verify_email_token(db, token=verify_tok)
            else:
                if not user.email_verified:
                    user.email_verified = True
                org = (await db.execute(select(Organization))).scalars().first()
                if org is None:
                    raise RuntimeError("Demo user exists without an organization.")

            org_settings = (
                await db.execute(
                    select(OrganizationSettings).where(
                        OrganizationSettings.organization_id == org.id
                    )
                )
            ).scalar_one_or_none()
            if org_settings is not None and enable_remediation:
                org_settings.allow_write_remediation = True

            account_id_str = f"demo-{str(org.id)[:8]}"
            if reset:
                DemoCloudAdapter.reset_state(account_id_str)

            account = (
                await db.execute(
                    select(CloudAccount).where(
                        CloudAccount.organization_id == org.id,
                        CloudAccount.provider == "demo",
                        CloudAccount.account_identifier == account_id_str,
                    )
                )
            ).scalar_one_or_none()
            if account is None:
                account = CloudAccount(
                    organization_id=org.id,
                    name="Demo Sandbox Cloud Target",
                    provider="demo",
                    account_identifier=account_id_str,
                    auth_mode="demo_sandbox",
                    access_mode="read_write" if enable_remediation else "read_only",
                    regions=["us-east-1", "us-west-2"],
                    status="pending_validation",
                )
                db.add(account)
                await db.flush()
                db.add(
                    CloudCredential(
                        organization_id=org.id,
                        cloud_account_id=account.id,
                        credential_type="demo_sandbox",
                        encrypted_payload=EnvelopeCrypto().encrypt_json(
                            {"auth_mode": "demo_sandbox", "sandbox": True},
                            aad=str(org.id),
                        ),
                        key_version=get_settings().credential_key_version,
                        is_active=True,
                    )
                )
                await db.flush()
            elif enable_remediation:
                account.access_mode = "read_write"

            feed = (
                await db.execute(
                    select(ThreatFeed).where(
                        ThreatFeed.organization_id == org.id,
                        ThreatFeed.name == "Demo Threat Intelligence Feed",
                    )
                )
            ).scalar_one_or_none()
            if feed is None:
                feed = ThreatFeed(
                    organization_id=org.id,
                    name="Demo Threat Intelligence Feed",
                    feed_type="manual",
                    last_status="synced",
                    indicator_count=1,
                )
                db.add(feed)
                await db.flush()

            ioc = (
                await db.execute(
                    select(ThreatIndicator).where(
                        ThreatIndicator.organization_id == org.id,
                        ThreatIndicator.indicator_type == "ip",
                        ThreatIndicator.indicator_value == "198.51.100.77",
                    )
                )
            ).scalar_one_or_none()
            if ioc is None:
                db.add(
                    ThreatIndicator(
                        organization_id=org.id,
                        feed_id=feed.id,
                        indicator_type="ip",
                        indicator_value="198.51.100.77",
                        source_name="Demo Threat Intelligence Feed",
                        confidence=0.95,
                        severity="critical",
                        description="Simulated TOR exit IP observed in Demo Cloud attack telemetry.",
                        tags=["demo", "tor-exit", "exfiltration"],
                    )
                )
                await db.flush()

            scan_summary = await ScanOrchestrator().scan_cloud_account(db, account)
            await ComplianceEngine().assess_framework(
                db, organization_id=org.id, framework_code="CIS", cloud_account_id=account.id
            )
            await AIInvestigationEngine().investigate(
                db,
                organization_id=org.id,
                asked_by_id=user.id,
                question="Why is demo-customer-exports-bucket exposed and what attacker chain was detected?",
            )
            await ReportingEngine().generate_report(
                db,
                organization_id=org.id,
                created_by_id=user.id,
                report_type="executive_summary",
                title="Demo Cloud Target Executive Posture",
                fmt="pdf",
            )
            await db.commit()

            return {
                "email": email,
                "password": password,
                "organization": org.name,
                "account_id": str(account.id),
                "discovered_assets": scan_summary.discovered_assets,
                "open_findings": scan_summary.open_findings,
                "incidents_correlated": scan_summary.incidents_correlated,
                "posture_score": scan_summary.posture_score,
            }
    finally:
        await dispose_engines()


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed CloudSentinel SQLite Demo Cloud Target.")
    parser.add_argument("--email", default="demo@cloudsentinel.io")
    parser.add_argument("--password", default="DemoCloudSentinel!2026")
    parser.add_argument("--org", default="CloudSentinel Demo Org")
    parser.add_argument("--reset", action="store_true", help="Reset Demo Sandbox JSON state first.")
    parser.add_argument("--read-only", action="store_true", help="Keep demo target read_only instead of read_write.")
    args = parser.parse_args()

    os.environ.setdefault("SQLITE_DATABASE_PATH", str((ROOT_DIR / "data" / "cloudsentinel.db").resolve()))
    os.environ.setdefault(
        "OBJECT_STORAGE_LOCAL_DIR", str((ROOT_DIR / "data" / "objects").resolve())
    )
    summary = asyncio.run(
        seed_demo_environment(
            email=args.email,
            password=args.password,
            organization_name=args.org,
            reset=args.reset,
            enable_remediation=not args.read_only,
        )
    )
    print("Demo Target seeded cleanly:")
    for k, v in summary.items():
        print(f"  {k}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
