"""End-to-end cloud account scan orchestration service."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.cloud.registry import get_cloud_adapter
from app.adapters.notifications.dispatcher import NotificationDispatcher
from app.core.metrics import metrics
from app.core.security import EnvelopeCrypto
from app.db.base import utcnow
from app.db.models import (
    CloudAccount,
    CloudCredential,
    CloudResource,
    Finding,
    Incident,
    OrganizationSettings,
)
from app.engines.correlation.engine import EventCorrelationEngine
from app.engines.detection.runner import DetectionEngine
from app.engines.discovery.service import AssetDiscoveryEngine
from app.engines.scoring.engine import calculate_posture_score
from app.engines.threat.engine import ThreatMonitoringEngine


class CloudScanValidationError(ValueError):
    """Permanent credential or permission validation error that should not autoretry."""


@dataclass(slots=True)
class AccountScanResult:
    cloud_account_id: uuid.UUID
    status: str
    discovered_assets: int
    created_assets: int
    updated_assets: int
    events_ingested: int
    anomalous_events: int
    open_findings: int
    resolved_findings: int
    incidents_correlated: int
    posture_score: float


class ScanOrchestrator:
    """Coordinates validation, asset discovery, event collection, detection, correlation, and notifications."""

    def __init__(self) -> None:
        self._discovery = AssetDiscoveryEngine()
        self._detection = DetectionEngine()
        self._threats = ThreatMonitoringEngine()
        self._correlation = EventCorrelationEngine()
        self._notifier = NotificationDispatcher()

    async def scan_cloud_account(
        self, db: AsyncSession, account: CloudAccount
    ) -> AccountScanResult:
        metrics.inc_counter("cloudsentinel_scans_total", labels={"provider": account.provider})
        cred = (
            await db.execute(
                select(CloudCredential).where(
                    CloudCredential.cloud_account_id == account.id,
                    CloudCredential.is_active.is_(True),
                )
            )
        ).scalar_one_or_none()
        if cred is None:
            raise ValueError("Cloud account has no active credentials configured.")

        creds_dict = EnvelopeCrypto().decrypt_json(
            cred.encrypted_payload, aad=str(account.organization_id)
        )
        adapter = get_cloud_adapter(account.provider)

        # Validate permissions prior to scanning
        val = await adapter.validate_connection(
            account.account_identifier, creds_dict, regions=account.regions or None
        )
        account.last_validated_at = utcnow()
        account.granted_permissions = val.granted_permissions
        account.health_message = val.message
        if not val.valid:
            account.status = val.status
            await db.flush()
            raise CloudScanValidationError(f"Cloud connection validation failed: {val.message}")

        account.status = "connected"

        # 1. Incremental Asset Discovery
        discovered, relationships = await adapter.discover_resources(
            account.account_identifier, creds_dict, regions=account.regions or None
        )
        disc_summary = await self._discovery.sync_assets(db, account, discovered, relationships)

        # 2. Event Collection & Behavioural Threat Monitoring
        norm_events = await adapter.collect_events(
            account.account_identifier,
            creds_dict,
            since=account.last_scan_at,
            regions=account.regions or None,
        )
        persisted_events = await self._threats.ingest_and_analyze_events(db, account, norm_events)
        anomalous_events = [e for e in persisted_events if e.is_anomalous]

        # 3. Rule-Based & OPA Misconfiguration Detection + Risk Scoring
        org_settings = (
            await db.execute(
                select(OrganizationSettings).where(
                    OrganizationSettings.organization_id == account.organization_id
                )
            )
        ).scalar_one_or_none()

        det_summary = await self._detection.evaluate_account(
            db,
            account,
            disc_summary.resources,
            scoring_weights=org_settings.scoring_weights_json if org_settings else None,
        )
        metrics.inc_counter(
            "cloudsentinel_findings_detected_total",
            value=float(det_summary.findings_open),
            labels={"provider": account.provider},
        )

        # 4. Native Cloud Security Findings (GuardDuty / Defender / SCC)
        native_findings = await adapter.collect_provider_findings(
            account.account_identifier, creds_dict, regions=account.regions or None
        )
        for nf in native_findings:
            fp = f"native:{account.id}:{nf.source}:{nf.external_finding_id}"[:128]
            existing_nf = (
                await db.execute(
                    select(Finding).where(
                        Finding.organization_id == account.organization_id,
                        Finding.fingerprint == fp,
                    )
                )
            ).scalar_one_or_none()
            if existing_nf is None:
                db.add(
                    Finding(
                        organization_id=account.organization_id,
                        cloud_account_id=account.id,
                        rule_code=f"NATIVE-{nf.source.upper()}",
                        fingerprint=fp,
                        source=nf.source,
                        provider=nf.provider,
                        region=nf.region,
                        title=nf.title[:300],
                        description=nf.description or nf.title,
                        risk_category=nf.risk_category,
                        severity=nf.severity,
                        status="open",
                        risk_score=82.0 if nf.severity in ("critical", "high") else 50.0,
                        remediation_instructions=nf.remediation_instructions,
                        standards_mappings=nf.standards_mappings,
                    )
                )
        await db.flush()

        # 5. Event Correlation into Incidents
        incidents = await self._correlation.correlate_organization(
            db, account.organization_id
        )
        if incidents:
            metrics.inc_counter(
                "cloudsentinel_incidents_created_total",
                value=float(len(incidents)),
            )

        # 6. Recalculate account posture score from stored DB counts
        open_findings = (
            await db.execute(
                select(Finding).where(
                    Finding.cloud_account_id == account.id,
                    Finding.status == "open",
                )
            )
        ).scalars().all()
        sev_counts: dict[str, int] = {}
        for f in open_findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

        active_inc_count = (
            await db.execute(
                select(func.count(Incident.id)).where(
                    Incident.organization_id == account.organization_id,
                    Incident.status.in_(["new", "investigating", "confirmed"]),
                )
            )
        ).scalar_one()

        active_assets = [r for r in disc_summary.resources if not r.is_deleted]
        posture_score, _ = calculate_posture_score(
            total_assets=len(active_assets),
            public_exposed_assets=sum(1 for a in active_assets if a.is_public),
            open_findings_by_severity=sev_counts,
            active_incidents_count=int(active_inc_count or 0),
            passed_checks=det_summary.passed_checks,
            total_checks=det_summary.passed_checks + det_summary.failed_checks,
        )
        account.posture_score = posture_score
        account.last_scan_at = utcnow()
        await db.flush()

        # 7. Dispatch alerts for critical findings or new incidents
        for f in open_findings:
            if f.severity == "critical":
                await self._notifier.dispatch_event(
                    db,
                    organization_id=account.organization_id,
                    event_type="finding.critical",
                    severity="critical",
                    provider=account.provider,
                    dedup_scope=str(f.id),
                    subject=f"Critical Finding: {f.title}",
                    payload={
                        "finding_id": str(f.id),
                        "rule_code": f.rule_code,
                        "provider": f.provider,
                        "risk_score": f.risk_score,
                    },
                )

        for inc in incidents:
            await self._notifier.dispatch_event(
                db,
                organization_id=account.organization_id,
                event_type="incident.detected",
                severity=inc.severity,
                provider=account.provider,
                dedup_scope=str(inc.id),
                subject=f"[{inc.severity.upper()}] Security Incident: {inc.title}",
                payload={
                    "incident_id": str(inc.id),
                    "severity": inc.severity,
                    "confidence": inc.confidence,
                    "identities": inc.associated_identities,
                },
            )

        return AccountScanResult(
            cloud_account_id=account.id,
            status="completed",
            discovered_assets=disc_summary.discovered_count,
            created_assets=disc_summary.created_count,
            updated_assets=disc_summary.updated_count,
            events_ingested=len(persisted_events),
            anomalous_events=len(anomalous_events),
            open_findings=len(open_findings),
            resolved_findings=det_summary.findings_resolved,
            incidents_correlated=len(incidents),
            posture_score=posture_score,
        )
