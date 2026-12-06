"""Dashboard overview metrics calculated strictly from live PostgreSQL tenant records."""

from __future__ import annotations

from collections import defaultdict

from fastapi import APIRouter, Depends
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permission
from app.db.models import (
    CloudAccount,
    CloudEvent,
    CloudResource,
    Finding,
    Incident,
    RuleExecution,
)
from app.engines.scoring.engine import calculate_posture_score
from app.db.session import get_db_session

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/overview")
async def get_dashboard_overview(
    ctx: AuthContext = Depends(require_permission("assets:read")),
    db: AsyncSession = Depends(get_db_session),
):
    org_id = ctx.organization_id

    accounts = (
        await db.execute(select(CloudAccount).where(CloudAccount.organization_id == org_id))
    ).scalars().all()
    assets = (
        await db.execute(
            select(CloudResource).where(
                CloudResource.organization_id == org_id,
                CloudResource.is_deleted.is_(False),
            )
        )
    ).scalars().all()
    findings = (
        await db.execute(select(Finding).where(Finding.organization_id == org_id))
    ).scalars().all()
    incidents = (
        await db.execute(select(Incident).where(Incident.organization_id == org_id))
    ).scalars().all()
    executions = (
        await db.execute(select(RuleExecution).where(RuleExecution.organization_id == org_id))
    ).scalars().all()
    recent_events = (
        await db.execute(
            select(CloudEvent)
            .where(CloudEvent.organization_id == org_id)
            .order_by(desc(CloudEvent.event_time))
            .limit(15)
        )
    ).scalars().all()

    open_findings = [f for f in findings if f.status == "open"]
    sev_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    provider_findings: dict[str, int] = defaultdict(int)
    region_risk: dict[str, dict[str, float | int]] = defaultdict(lambda: {"findings": 0, "risk_sum": 0.0})

    for f in open_findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        provider_findings[f.provider] += 1
        region_risk[f.region]["findings"] += 1
        region_risk[f.region]["risk_sum"] += f.risk_score

    active_incidents = [
        i for i in incidents if i.status in ("new", "investigating", "confirmed")
    ]
    passed_checks = sum(1 for e in executions if e.outcome == "passed")
    total_checks = sum(1 for e in executions if e.outcome in ("passed", "failed"))

    posture_score, posture_breakdown = calculate_posture_score(
        total_assets=len(assets),
        public_exposed_assets=sum(1 for a in assets if a.is_public),
        open_findings_by_severity=sev_counts,
        active_incidents_count=len(active_incidents),
        passed_checks=passed_checks,
        total_checks=total_checks,
    )

    provider_posture = []
    for prov in ("aws", "azure", "gcp", "demo"):
        prov_accts = [a for a in accounts if a.provider == prov]
        prov_assets = [a for a in assets if a.provider == prov]
        prov_open = [f for f in open_findings if f.provider == prov]
        if prov_accts or prov_assets:
            avg_p = (
                round(sum(a.posture_score for a in prov_accts) / len(prov_accts), 2)
                if prov_accts
                else 100.0
            )
            provider_posture.append(
                {
                    "provider": prov,
                    "accounts": len(prov_accts),
                    "assets": len(prov_assets),
                    "open_findings": len(prov_open),
                    "posture_score": avg_p,
                }
            )

    trend_buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"open": 0, "resolved": 0})
    for f in findings:
        day = f.first_detected_at.strftime("%Y-%m-%d")
        trend_buckets[day]["open"] += 1
        if f.resolved_at:
            rday = f.resolved_at.strftime("%Y-%m-%d")
            trend_buckets[rday]["resolved"] += 1

    trends = [
        {"date": d, "detected": v["open"], "resolved": v["resolved"]}
        for d, v in sorted(trend_buckets.items())[-14:]
    ]

    return {
        "total_cloud_accounts": len(accounts),
        "total_assets": len(assets),
        "exposed_assets": sum(1 for a in assets if a.is_public),
        "high_risk_assets": sum(1 for a in assets if a.risk_score >= 60.0),
        "security_posture_score": posture_score,
        "posture_breakdown": posture_breakdown,
        "critical_findings": sev_counts["critical"],
        "high_findings": sev_counts["high"],
        "severity_distribution": sev_counts,
        "active_incidents": len(active_incidents),
        "suspicious_events_count": sum(1 for e in recent_events if e.is_anomalous),
        "provider_posture": provider_posture,
        "region_distribution": [
            {
                "region": reg,
                "findings": int(vals["findings"]),
                "avg_risk": round(vals["risk_sum"] / max(1, int(vals["findings"])), 2),
            }
            for reg, vals in sorted(region_risk.items())
        ],
        "misconfiguration_trends": trends,
        "recent_events": [
            {
                "id": str(e.id),
                "event_time": e.event_time,
                "provider": e.provider,
                "action": e.action,
                "actor_id": e.actor_id,
                "source_ip": e.source_ip,
                "is_anomalous": e.is_anomalous,
                "anomaly_score": e.anomaly_score,
                "status": e.status,
            }
            for e in recent_events
        ],
    }
