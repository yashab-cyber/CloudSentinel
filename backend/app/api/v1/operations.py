"""Notifications, Reports, Audit Logs, Integrations, Schedules, Search, and Settings routes."""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permission
from app.core.security import EnvelopeCrypto
from app.core.ssrf import SSRFBlockedError, validate_outbound_url
from app.core.storage import get_object_storage
from app.db.models import (
    AuditLog,
    Integration,
    NotificationChannel,
    NotificationDelivery,
    OrganizationSettings,
    Report,
    ScheduledScan,
)
from app.db.session import get_db_session
from app.engines.reporting.engine import ReportingEngine
from app.schemas.models import (
    IntegrationCreateRequest,
    NotificationChannelCreateRequest,
    OrganizationSettingsUpdateRequest,
    ReportCreateRequest,
    ScheduledScanCreateRequest,
)
from app.services.audit_service import record_audit_event
from app.services.search_service import UnifiedSearchService

ops_router = APIRouter(tags=["Operations"])


# --- Notifications ---

@ops_router.get("/notifications")
async def list_notification_channels(
    ctx: AuthContext = Depends(require_permission("notifications:read")),
    db: AsyncSession = Depends(get_db_session),
):
    rows = (
        await db.execute(
            select(NotificationChannel).where(
                NotificationChannel.organization_id == ctx.organization_id
            )
        )
    ).scalars().all()
    return [
        {
            "id": str(c.id),
            "name": c.name,
            "channel": c.channel,
            "destination_display": c.destination_display,
            "min_severity": c.min_severity,
            "event_types": c.event_types,
            "providers": c.providers,
            "suppression_minutes": c.suppression_minutes,
            "digest_frequency": c.digest_frequency,
            "escalation_minutes": c.escalation_minutes,
            "enabled": c.enabled,
        }
        for c in rows
    ]


@ops_router.post("/notifications", status_code=status.HTTP_201_CREATED)
async def create_notification_channel(
    payload: NotificationChannelCreateRequest,
    ctx: AuthContext = Depends(require_permission("notifications:write")),
    db: AsyncSession = Depends(get_db_session),
):
    cfg_secret: dict[str, str] = {}
    dest_display = payload.destination
    if payload.channel == "email":
        cfg_secret["recipient"] = payload.destination
    else:
        try:
            validate_outbound_url(payload.destination, allow_http=(payload.channel == "webhook"))
        except SSRFBlockedError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        cfg_secret["webhook_url"] = payload.destination
        if payload.signing_secret:
            cfg_secret["signing_secret"] = payload.signing_secret
        # Mask URL path/token in display representation
        dest_display = payload.destination.split("?")[0][:48] + "..."

    enc = EnvelopeCrypto().encrypt_json(cfg_secret, aad=str(ctx.organization_id))
    ch = NotificationChannel(
        organization_id=ctx.organization_id,
        name=payload.name,
        channel=payload.channel,
        destination_display=dest_display,
        encrypted_config=enc,
        min_severity=payload.min_severity,
        event_types=payload.event_types,
        providers=payload.providers,
        suppression_minutes=payload.suppression_minutes,
        digest_frequency=payload.digest_frequency,
        escalation_minutes=payload.escalation_minutes,
    )
    db.add(ch)
    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="notification_channel.created",
        resource_type="notification_channel",
        resource_id=payload.name,
        details={"channel": payload.channel, "min_severity": payload.min_severity},
    )
    await db.flush()
    return {"id": str(ch.id), "name": ch.name, "channel": ch.channel}


@ops_router.get("/notifications/deliveries")
async def list_notification_deliveries(
    ctx: AuthContext = Depends(require_permission("notifications:read")),
    db: AsyncSession = Depends(get_db_session),
):
    rows = (
        await db.execute(
            select(NotificationDelivery)
            .where(NotificationDelivery.organization_id == ctx.organization_id)
            .order_by(desc(NotificationDelivery.created_at))
            .limit(100)
        )
    ).scalars().all()
    return [
        {
            "id": str(d.id),
            "notification_id": str(d.notification_id),
            "subject": d.subject,
            "status": d.status,
            "attempts": d.attempts,
            "last_error": d.last_error,
            "delivered_at": d.delivered_at,
            "created_at": d.created_at,
        }
        for d in rows
    ]


# --- Reports ---

@ops_router.get("/reports")
async def list_reports(
    ctx: AuthContext = Depends(require_permission("reports:read")),
    db: AsyncSession = Depends(get_db_session),
):
    rows = (
        await db.execute(
            select(Report)
            .where(Report.organization_id == ctx.organization_id)
            .order_by(desc(Report.created_at))
            .limit(100)
        )
    ).scalars().all()
    return [
        {
            "id": str(r.id),
            "report_type": r.report_type,
            "title": r.title,
            "format": r.format,
            "status": r.status,
            "file_size_bytes": r.file_size_bytes,
            "generated_at": r.generated_at,
        }
        for r in rows
    ]


@ops_router.post("/reports", status_code=status.HTTP_201_CREATED)
async def generate_report(
    payload: ReportCreateRequest,
    ctx: AuthContext = Depends(require_permission("reports:write")),
    db: AsyncSession = Depends(get_db_session),
):
    report = await ReportingEngine().generate_report(
        db,
        organization_id=ctx.organization_id,
        created_by_id=ctx.user.id,
        report_type=payload.report_type,
        title=payload.title,
        fmt=payload.format,
        filters=payload.filters,
    )
    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="report.generated",
        resource_type="report",
        resource_id=str(report.id),
        details={"report_type": report.report_type, "format": report.format},
    )
    return {
        "id": str(report.id),
        "title": report.title,
        "format": report.format,
        "status": report.status,
        "file_size_bytes": report.file_size_bytes,
        "generated_at": report.generated_at,
    }


@ops_router.get("/reports/{report_id}/download")
async def download_report(
    report_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permission("reports:read")),
    db: AsyncSession = Depends(get_db_session),
):
    report = (
        await db.execute(
            select(Report).where(
                Report.id == report_id,
                Report.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if report is None or not report.object_key:
        raise HTTPException(status_code=404, detail="Report file not found.")

    data = await get_object_storage().get_bytes(report.object_key)
    media_type = "application/pdf" if report.format == "pdf" else "text/csv"
    return Response(
        content=data,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="cloudsentinel-{report.report_type}-{report.id}.{report.format}"'
        },
    )


# --- Audit Logs ---

@ops_router.get("/audit-logs")
async def list_audit_logs(
    action: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    ctx: AuthContext = Depends(require_permission("audit:read")),
    db: AsyncSession = Depends(get_db_session),
):
    stmt = select(AuditLog).where(AuditLog.organization_id == ctx.organization_id)
    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action}%"))
    rows = (await db.execute(stmt.order_by(desc(AuditLog.created_at)).limit(limit))).scalars().all()
    return [
        {
            "id": str(a.id),
            "actor_email": a.actor_email,
            "action": a.action,
            "resource_type": a.resource_type,
            "resource_id": a.resource_id,
            "ip_address": a.ip_address,
            "status": a.status,
            "details": a.details_json,
            "entry_hash": a.entry_hash,
            "prev_hash": a.prev_hash,
            "created_at": a.created_at,
        }
        for a in rows
    ]


# --- Integrations & Scheduled Scans ---

@ops_router.get("/integrations")
async def list_integrations(
    ctx: AuthContext = Depends(require_permission("integrations:read")),
    db: AsyncSession = Depends(get_db_session),
):
    rows = (
        await db.execute(
            select(Integration).where(Integration.organization_id == ctx.organization_id)
        )
    ).scalars().all()
    return [
        {
            "id": str(i.id),
            "integration_type": i.integration_type,
            "name": i.name,
            "status": i.status,
            "config_json": i.config_json,
            "last_checked_at": i.last_checked_at,
            "last_error": i.last_error,
        }
        for i in rows
    ]


@ops_router.post("/integrations", status_code=status.HTTP_201_CREATED)
async def create_integration(
    payload: IntegrationCreateRequest,
    ctx: AuthContext = Depends(require_permission("integrations:write")),
    db: AsyncSession = Depends(get_db_session),
):
    enc_secrets = None
    if payload.secrets:
        enc_secrets = EnvelopeCrypto().encrypt_json(payload.secrets, aad=str(ctx.organization_id))
    integ = Integration(
        organization_id=ctx.organization_id,
        integration_type=payload.integration_type,
        name=payload.name,
        config_json=payload.config_json,
        encrypted_secrets=enc_secrets,
    )
    db.add(integ)
    await db.flush()
    return {"id": str(integ.id), "name": integ.name, "status": integ.status}


@ops_router.get("/schedules")
async def list_schedules(
    ctx: AuthContext = Depends(require_permission("integrations:read")),
    db: AsyncSession = Depends(get_db_session),
):
    rows = (
        await db.execute(
            select(ScheduledScan).where(ScheduledScan.organization_id == ctx.organization_id)
        )
    ).scalars().all()
    return [
        {
            "id": str(s.id),
            "name": s.name,
            "cloud_account_id": str(s.cloud_account_id) if s.cloud_account_id else None,
            "job_type": s.job_type,
            "cron_expression": s.cron_expression,
            "enabled": s.enabled,
            "last_run_at": s.last_run_at,
            "next_run_at": s.next_run_at,
        }
        for s in rows
    ]


@ops_router.post("/schedules", status_code=status.HTTP_201_CREATED)
async def create_schedule(
    payload: ScheduledScanCreateRequest,
    ctx: AuthContext = Depends(require_permission("integrations:write")),
    db: AsyncSession = Depends(get_db_session),
):
    sched = ScheduledScan(
        organization_id=ctx.organization_id,
        cloud_account_id=payload.cloud_account_id,
        name=payload.name,
        job_type=payload.job_type,
        cron_expression=payload.cron_expression,
        config_json=payload.config_json,
    )
    db.add(sched)
    await db.flush()
    return {"id": str(sched.id), "name": sched.name}


# --- Unified Investigation Search ---

@ops_router.get("/search")
async def unified_search(
    q: str | None = Query(default=None),
    provider: str | None = Query(default=None),
    region: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    actor: str | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    start_time: datetime | None = Query(default=None),
    end_time: datetime | None = Query(default=None),
    ctx: AuthContext = Depends(require_permission("assets:read")),
    db: AsyncSession = Depends(get_db_session),
):
    res = await UnifiedSearchService().search(
        db,
        organization_id=ctx.organization_id,
        query=q,
        provider=provider,
        region=region,
        severity=severity,
        actor=actor,
        source_ip=source_ip,
        event_type=event_type,
        start_time=start_time,
        end_time=end_time,
    )
    return {
        "resources": [
            {
                "id": str(r.id),
                "external_id": r.external_id,
                "name": r.name,
                "provider": r.provider,
                "region": r.region,
                "resource_type": r.resource_type,
                "risk_score": r.risk_score,
                "security_status": r.security_status,
            }
            for r in res["resources"]
        ],
        "findings": [
            {
                "id": str(f.id),
                "rule_code": f.rule_code,
                "title": f.title,
                "severity": f.severity,
                "status": f.status,
                "risk_score": f.risk_score,
            }
            for f in res["findings"]
        ],
        "incidents": [
            {
                "id": str(i.id),
                "title": i.title,
                "severity": i.severity,
                "status": i.status,
            }
            for i in res["incidents"]
        ],
        "events": [
            {
                "id": str(e.id),
                "event_time": e.event_time,
                "action": e.action,
                "actor_id": e.actor_id,
                "source_ip": e.source_ip,
                "provider": e.provider,
                "is_anomalous": e.is_anomalous,
            }
            for e in res["events"]
        ],
    }


# --- Organization Settings ---

@ops_router.get("/settings")
async def get_org_settings(
    ctx: AuthContext = Depends(require_permission("org:read")),
    db: AsyncSession = Depends(get_db_session),
):
    s = (
        await db.execute(
            select(OrganizationSettings).where(
                OrganizationSettings.organization_id == ctx.organization_id
            )
        )
    ).scalar_one_or_none()
    if s is None:
        s = OrganizationSettings(organization_id=ctx.organization_id)
        db.add(s)
        await db.flush()
    return {
        "retention_events_days": s.retention_events_days,
        "retention_snapshots_days": s.retention_snapshots_days,
        "retention_audit_days": s.retention_audit_days,
        "ai_provider": s.ai_provider,
        "ai_model": s.ai_model,
        "ai_endpoint": s.ai_endpoint,
        "ai_api_key_configured": bool(s.encrypted_ai_api_key),
        "require_mfa": s.require_mfa,
        "allow_write_remediation": s.allow_write_remediation,
        "dual_control_emergency_remediation": s.dual_control_emergency_remediation,
        "scoring_weights_json": s.scoring_weights_json,
        "oidc_configured": bool(s.oidc_config_json),
    }


@ops_router.patch("/settings")
async def update_org_settings(
    payload: OrganizationSettingsUpdateRequest,
    ctx: AuthContext = Depends(require_permission("org:manage")),
    db: AsyncSession = Depends(get_db_session),
):
    s = (
        await db.execute(
            select(OrganizationSettings).where(
                OrganizationSettings.organization_id == ctx.organization_id
            )
        )
    ).scalar_one_or_none()
    if s is None:
        s = OrganizationSettings(organization_id=ctx.organization_id)
        db.add(s)
        await db.flush()

    data = payload.model_dump(exclude_none=True)
    ai_api_key = data.pop("ai_api_key", None)
    if ai_api_key:
        s.encrypted_ai_api_key = EnvelopeCrypto().encrypt_json(
            {"api_key": ai_api_key}, aad=str(ctx.organization_id)
        )
    if data.get("ai_endpoint"):
        try:
            validate_outbound_url(
                data["ai_endpoint"],
                allow_private=(data.get("ai_provider", s.ai_provider) == "ollama"),
            )
        except SSRFBlockedError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    for field, val in data.items():
        setattr(s, field, val)

    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="organization.settings_updated",
        resource_type="organization_settings",
        resource_id=str(ctx.organization_id),
        details={k: v for k, v in data.items()},
    )
    await db.flush()
    return {"status": "updated"}
