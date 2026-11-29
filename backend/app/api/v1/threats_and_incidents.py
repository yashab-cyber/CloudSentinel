"""Threat monitoring, cloud event explorer, ingestion, and incident management routes."""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.cloud.base import NormalizedCloudEvent
from app.api.deps import AuthContext, require_permission
from app.db.base import utcnow
from app.db.models import (
    CloudAccount,
    CloudEvent,
    Incident,
    IncidentFinding,
    IncidentLink,
    IncidentTimeline,
    InvestigationNote,
)
from app.db.session import get_db_session
from app.engines.correlation.engine import EventCorrelationEngine
from app.engines.reporting.engine import ReportingEngine
from app.engines.threat.engine import ThreatMonitoringEngine
from app.schemas.models import (
    CloudEventBatchIngestRequest,
    IncidentCreateRequest,
    IncidentLinkRequest,
    IncidentUpdateRequest,
    InvestigationNoteCreateRequest,
)
from app.services.audit_service import record_audit_event

threats_router = APIRouter(tags=["Threat Monitoring"])
incidents_router = APIRouter(prefix="/incidents", tags=["Incidents"])


@threats_router.get("/threats")
async def list_threats(
    provider: str | None = Query(default=None),
    min_score: float = Query(default=25.0, ge=0.0, le=100.0),
    limit: int = Query(default=50, ge=1, le=200),
    ctx: AuthContext = Depends(require_permission("threats:read")),
    db: AsyncSession = Depends(get_db_session),
):
    stmt = select(CloudEvent).where(
        CloudEvent.organization_id == ctx.organization_id,
        CloudEvent.is_anomalous.is_(True),
        CloudEvent.anomaly_score >= min_score,
    )
    if provider:
        stmt = stmt.where(CloudEvent.provider == provider)
    rows = (await db.execute(stmt.order_by(desc(CloudEvent.event_time)).limit(limit))).scalars().all()
    return [
        {
            "id": str(e.id),
            "cloud_account_id": str(e.cloud_account_id),
            "provider": e.provider,
            "region": e.region,
            "event_time": e.event_time,
            "event_type": e.event_type,
            "action": e.action,
            "actor_id": e.actor_id,
            "resource_external_id": e.resource_external_id,
            "source_ip": e.source_ip,
            "geo_country": e.geo_country,
            "status": e.status,
            "anomaly_score": e.anomaly_score,
            "anomaly_reasons": e.anomaly_reasons,
            "threat_intel_matches": e.threat_intel_matches,
        }
        for e in rows
    ]


@threats_router.get("/threats/{event_id}")
async def get_threat_detail(
    event_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permission("threats:read")),
    db: AsyncSession = Depends(get_db_session),
):
    ev = (
        await db.execute(
            select(CloudEvent).where(
                CloudEvent.id == event_id,
                CloudEvent.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if ev is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat event not found.")
    return {
        "id": str(ev.id),
        "provider": ev.provider,
        "region": ev.region,
        "event_time": ev.event_time,
        "event_type": ev.event_type,
        "action": ev.action,
        "actor_id": ev.actor_id,
        "actor_type": ev.actor_type,
        "resource_external_id": ev.resource_external_id,
        "source_ip": ev.source_ip,
        "user_agent": ev.user_agent,
        "geo_country": ev.geo_country,
        "geo_city": ev.geo_city,
        "asn": ev.asn,
        "status": ev.status,
        "bytes_transferred": ev.bytes_transferred,
        "is_anomalous": ev.is_anomalous,
        "anomaly_score": ev.anomaly_score,
        "anomaly_reasons": ev.anomaly_reasons,
        "threat_intel_matches": ev.threat_intel_matches,
        "raw_metadata": ev.raw_metadata,
    }


@threats_router.get("/events")
async def list_events(
    provider: str | None = Query(default=None),
    actor_id: str | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    anomalous_only: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    ctx: AuthContext = Depends(require_permission("threats:read")),
    db: AsyncSession = Depends(get_db_session),
):
    stmt = select(CloudEvent).where(CloudEvent.organization_id == ctx.organization_id)
    if provider:
        stmt = stmt.where(CloudEvent.provider == provider)
    if actor_id:
        stmt = stmt.where(CloudEvent.actor_id.ilike(f"%{actor_id}%"))
    if source_ip:
        stmt = stmt.where(CloudEvent.source_ip == source_ip)
    if event_type:
        stmt = stmt.where(CloudEvent.event_type.ilike(f"%{event_type}%"))
    if start_time:
        stmt = stmt.where(CloudEvent.event_time >= start_time)
    if end_time:
        stmt = stmt.where(CloudEvent.event_time <= end_time)
    if anomalous_only:
        stmt = stmt.where(CloudEvent.is_anomalous.is_(True))
    rows = (await db.execute(stmt.order_by(desc(CloudEvent.event_time)).limit(limit))).scalars().all()
    return [
        {
            "id": str(e.id),
            "event_time": e.event_time,
            "provider": e.provider,
            "region": e.region,
            "event_type": e.event_type,
            "action": e.action,
            "actor_id": e.actor_id,
            "resource_external_id": e.resource_external_id,
            "source_ip": e.source_ip,
            "geo_country": e.geo_country,
            "status": e.status,
            "is_anomalous": e.is_anomalous,
            "anomaly_score": e.anomaly_score,
            "anomaly_reasons": e.anomaly_reasons,
            "threat_intel_matches": e.threat_intel_matches,
        }
        for e in rows
    ]


@threats_router.post("/events/ingest", status_code=status.HTTP_201_CREATED)
async def ingest_events_batch(
    payload: CloudEventBatchIngestRequest,
    ctx: AuthContext = Depends(require_permission("threats:write")),
    db: AsyncSession = Depends(get_db_session),
):
    """Ingest normalized cloud audit events, evaluate anomalies & IOCs, and correlate incidents."""
    acct = (
        await db.execute(
            select(CloudAccount).where(
                CloudAccount.id == payload.cloud_account_id,
                CloudAccount.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if acct is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cloud account not found.")

    norm = [NormalizedCloudEvent(**item.model_dump()) for item in payload.events]
    persisted = await ThreatMonitoringEngine().ingest_and_analyze_events(db, acct, norm)
    incidents = await EventCorrelationEngine().correlate_organization(db, ctx.organization_id)
    return {
        "ingested_count": len(persisted),
        "anomalous_count": sum(1 for e in persisted if e.is_anomalous),
        "incidents_correlated": [str(i.id) for i in incidents],
    }


@incidents_router.get("")
async def list_incidents(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    ctx: AuthContext = Depends(require_permission("incidents:read")),
    db: AsyncSession = Depends(get_db_session),
):
    stmt = select(Incident).where(Incident.organization_id == ctx.organization_id)
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    rows = (await db.execute(stmt.order_by(desc(Incident.last_observed_at)))).scalars().all()
    return [
        {
            "id": str(i.id),
            "title": i.title,
            "description": i.description,
            "severity": i.severity,
            "confidence": i.confidence,
            "status": i.status,
            "first_detected_at": i.first_detected_at,
            "last_observed_at": i.last_observed_at,
            "affected_asset_ids": i.affected_asset_ids,
            "associated_identities": i.associated_identities,
            "assigned_to_id": str(i.assigned_to_id) if i.assigned_to_id else None,
        }
        for i in rows
    ]


@incidents_router.post("", status_code=status.HTTP_201_CREATED)
async def create_incident(
    payload: IncidentCreateRequest,
    ctx: AuthContext = Depends(require_permission("incidents:write")),
    db: AsyncSession = Depends(get_db_session),
):
    now = utcnow()
    inc = Incident(
        organization_id=ctx.organization_id,
        correlation_key=f"manual:{uuid.uuid4()}",
        title=payload.title,
        description=payload.description,
        severity=payload.severity,
        confidence=0.85,
        status="new",
        first_detected_at=now,
        last_observed_at=now,
        affected_asset_ids=payload.affected_asset_ids,
        associated_identities=payload.associated_identities,
    )
    db.add(inc)
    await db.flush()
    for fid in payload.finding_ids:
        db.add(IncidentFinding(incident_id=inc.id, finding_id=fid))
    db.add(
        IncidentTimeline(
            organization_id=ctx.organization_id,
            incident_id=inc.id,
            event_time=now,
            entry_type="status_change",
            title="Incident opened manually",
            description=payload.description,
            actor=ctx.user.email,
        )
    )
    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="incident.created",
        resource_type="incident",
        resource_id=str(inc.id),
    )
    return {"id": str(inc.id), "status": inc.status}


@incidents_router.get("/{incident_id}")
async def get_incident_detail(
    incident_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permission("incidents:read")),
    db: AsyncSession = Depends(get_db_session),
):
    inc = (
        await db.execute(
            select(Incident).where(
                Incident.id == incident_id,
                Incident.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    timeline = (
        await db.execute(
            select(IncidentTimeline)
            .where(IncidentTimeline.incident_id == inc.id)
            .order_by(IncidentTimeline.event_time.asc())
        )
    ).scalars().all()
    notes = (
        await db.execute(
            select(InvestigationNote)
            .where(InvestigationNote.incident_id == inc.id)
            .order_by(InvestigationNote.created_at.asc())
        )
    ).scalars().all()
    finding_links = (
        await db.execute(select(IncidentFinding).where(IncidentFinding.incident_id == inc.id))
    ).scalars().all()
    inc_links = (
        await db.execute(select(IncidentLink).where(IncidentLink.incident_id == inc.id))
    ).scalars().all()

    return {
        "id": str(inc.id),
        "title": inc.title,
        "description": inc.description,
        "severity": inc.severity,
        "confidence": inc.confidence,
        "status": inc.status,
        "first_detected_at": inc.first_detected_at,
        "last_observed_at": inc.last_observed_at,
        "affected_asset_ids": inc.affected_asset_ids,
        "associated_identities": inc.associated_identities,
        "evidence_summary": inc.evidence_summary,
        "recommended_actions": inc.recommended_actions,
        "assigned_to_id": str(inc.assigned_to_id) if inc.assigned_to_id else None,
        "false_positive_reason": inc.false_positive_reason,
        "resolution_history": inc.resolution_history,
        "related_finding_ids": [str(fl.finding_id) for fl in finding_links],
        "linked_incident_ids": [str(il.related_incident_id) for il in inc_links],
        "timeline": [
            {
                "id": str(t.id),
                "event_time": t.event_time,
                "entry_type": t.entry_type,
                "title": t.title,
                "description": t.description,
                "actor": t.actor,
                "evidence": t.evidence_json,
            }
            for t in timeline
        ],
        "notes": [
            {
                "id": str(n.id),
                "author_email": n.author_email,
                "content": n.content,
                "created_at": n.created_at,
            }
            for n in notes
        ],
    }


@incidents_router.patch("/{incident_id}")
async def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdateRequest,
    ctx: AuthContext = Depends(require_permission("incidents:write")),
    db: AsyncSession = Depends(get_db_session),
):
    inc = (
        await db.execute(
            select(Incident).where(
                Incident.id == incident_id,
                Incident.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    now = utcnow()
    if payload.status:
        if payload.status == "false_positive" and not payload.false_positive_reason:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="A false_positive_reason is required when marking an incident as false_positive.",
            )
        old_status = inc.status
        inc.status = payload.status
        if payload.false_positive_reason:
            inc.false_positive_reason = payload.false_positive_reason
        if payload.status in ("resolved", "closed"):
            inc.resolved_at = now
        hist = list(inc.resolution_history or [])
        hist.append(
            {
                "from": old_status,
                "to": payload.status,
                "actor": ctx.user.email,
                "note": payload.resolution_note or payload.false_positive_reason,
                "timestamp": now.isoformat(),
            }
        )
        inc.resolution_history = hist
        db.add(
            IncidentTimeline(
                organization_id=ctx.organization_id,
                incident_id=inc.id,
                event_time=now,
                entry_type="status_change",
                title=f"Status changed from {old_status} to {payload.status}",
                description=payload.resolution_note or payload.false_positive_reason or "Analyst status transition.",
                actor=ctx.user.email,
            )
        )

    if payload.assigned_to_id is not None:
        inc.assigned_to_id = payload.assigned_to_id

    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="incident.updated",
        resource_type="incident",
        resource_id=str(inc.id),
        details=payload.model_dump(exclude_none=True),
    )
    await db.flush()
    return {"id": str(inc.id), "status": inc.status, "assigned_to_id": inc.assigned_to_id}


@incidents_router.post("/{incident_id}/notes", status_code=status.HTTP_201_CREATED)
async def add_investigation_note(
    incident_id: uuid.UUID,
    payload: InvestigationNoteCreateRequest,
    ctx: AuthContext = Depends(require_permission("incidents:write")),
    db: AsyncSession = Depends(get_db_session),
):
    inc = (
        await db.execute(
            select(Incident).where(
                Incident.id == incident_id,
                Incident.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    note = InvestigationNote(
        organization_id=ctx.organization_id,
        incident_id=inc.id,
        author_id=ctx.user.id,
        author_email=ctx.user.email,
        content=payload.content,
    )
    db.add(note)
    db.add(
        IncidentTimeline(
            organization_id=ctx.organization_id,
            incident_id=inc.id,
            event_time=utcnow(),
            entry_type="note",
            title="Analyst note added",
            description=payload.content,
            actor=ctx.user.email,
        )
    )
    await db.flush()
    return {"id": str(note.id), "author_email": note.author_email, "created_at": note.created_at}


@incidents_router.post("/{incident_id}/link", status_code=status.HTTP_201_CREATED)
async def link_incidents(
    incident_id: uuid.UUID,
    payload: IncidentLinkRequest,
    ctx: AuthContext = Depends(require_permission("incidents:write")),
    db: AsyncSession = Depends(get_db_session),
):
    if incident_id == payload.related_incident_id:
        raise HTTPException(status_code=400, detail="Cannot link an incident to itself.")
    rows = (
        await db.execute(
            select(Incident).where(
                Incident.organization_id == ctx.organization_id,
                Incident.id.in_([incident_id, payload.related_incident_id]),
            )
        )
    ).scalars().all()
    if len(rows) != 2:
        raise HTTPException(status_code=404, detail="One or both incidents not found.")
    link = IncidentLink(
        organization_id=ctx.organization_id,
        incident_id=incident_id,
        related_incident_id=payload.related_incident_id,
        link_type=payload.link_type,
    )
    db.add(link)
    await db.flush()
    return {"id": str(link.id), "status": "linked"}


@incidents_router.post("/{incident_id}/export")
async def export_incident_report(
    incident_id: uuid.UUID,
    fmt: str = Query(default="pdf"),
    ctx: AuthContext = Depends(require_permission("reports:write")),
    db: AsyncSession = Depends(get_db_session),
):
    inc = (
        await db.execute(
            select(Incident).where(
                Incident.id == incident_id,
                Incident.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if inc is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    report = await ReportingEngine().generate_report(
        db,
        organization_id=ctx.organization_id,
        created_by_id=ctx.user.id,
        report_type="incident_investigation",
        title=f"Incident Report - {inc.title[:80]}",
        fmt=fmt,
        filters={"incident_id": str(inc.id)},
    )
    return {"report_id": str(report.id), "format": report.format, "status": report.status}
