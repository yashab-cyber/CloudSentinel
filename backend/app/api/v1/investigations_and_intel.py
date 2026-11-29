"""AI Investigation and Threat Intelligence endpoints."""

from __future__ import annotations

import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permission
from app.core.security import EnvelopeCrypto
from app.core.ssrf import SSRFBlockedError, validate_outbound_url
from app.db.base import utcnow
from app.db.models import AIInvestigation, ThreatFeed, ThreatIndicator
from app.db.session import get_db_session
from app.engines.ai.engine import AIInvestigationEngine
from app.engines.threat_intel.engine import ThreatIntelEngine
from app.schemas.models import (
    AIInvestigationRequest,
    ThreatFeedCreateRequest,
    ThreatIndicatorCreateRequest,
    ThreatIndicatorUpdateRequest,
)
from app.services.audit_service import record_audit_event

investigations_router = APIRouter(prefix="/investigations", tags=["AI Investigation"])
intel_router = APIRouter(prefix="/threat-intel", tags=["Threat Intelligence"])


@investigations_router.get("")
async def list_investigations(
    ctx: AuthContext = Depends(require_permission("incidents:read")),
    db: AsyncSession = Depends(get_db_session),
):
    rows = (
        await db.execute(
            select(AIInvestigation)
            .where(AIInvestigation.organization_id == ctx.organization_id)
            .order_by(desc(AIInvestigation.created_at))
            .limit(50)
        )
    ).scalars().all()
    return [
        {
            "id": str(r.id),
            "question": r.question,
            "provider": r.provider,
            "model": r.model,
            "fallback_used": r.fallback_used,
            "summary_answer": r.summary_answer,
            "created_at": r.created_at,
        }
        for r in rows
    ]


@investigations_router.post("", status_code=status.HTTP_201_CREATED)
async def create_investigation(
    payload: AIInvestigationRequest,
    ctx: AuthContext = Depends(require_permission("investigations:run")),
    db: AsyncSession = Depends(get_db_session),
):
    rec = await AIInvestigationEngine().investigate(
        db,
        organization_id=ctx.organization_id,
        question=payload.question,
        asked_by_id=ctx.user.id,
        incident_id=payload.incident_id,
        finding_id=payload.finding_id,
        resource_id=payload.resource_id,
    )
    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="ai_investigation.executed",
        resource_type="ai_investigation",
        resource_id=str(rec.id),
        details={"provider": rec.provider, "model": rec.model},
    )
    return {
        "id": str(rec.id),
        "question": rec.question,
        "provider": rec.provider,
        "model": rec.model,
        "fallback_used": rec.fallback_used,
        "context_hash": rec.context_hash,
        "summary_answer": rec.summary_answer,
        "confirmed_observations": rec.confirmed_observations,
        "suspected_threats": rec.suspected_threats,
        "ai_hypotheses": rec.ai_hypotheses,
        "citations": rec.citations,
        "recommended_next_steps": rec.recommended_next_steps,
        "created_at": rec.created_at,
    }


@investigations_router.get("/{investigation_id}")
async def get_investigation(
    investigation_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permission("incidents:read")),
    db: AsyncSession = Depends(get_db_session),
):
    rec = (
        await db.execute(
            select(AIInvestigation).where(
                AIInvestigation.id == investigation_id,
                AIInvestigation.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    return {
        "id": str(rec.id),
        "question": rec.question,
        "provider": rec.provider,
        "model": rec.model,
        "fallback_used": rec.fallback_used,
        "context_hash": rec.context_hash,
        "summary_answer": rec.summary_answer,
        "confirmed_observations": rec.confirmed_observations,
        "suspected_threats": rec.suspected_threats,
        "ai_hypotheses": rec.ai_hypotheses,
        "citations": rec.citations,
        "recommended_next_steps": rec.recommended_next_steps,
        "created_at": rec.created_at,
    }


@intel_router.get("/feeds")
async def list_feeds(
    ctx: AuthContext = Depends(require_permission("threats:read")),
    db: AsyncSession = Depends(get_db_session),
):
    rows = (
        await db.execute(
            select(ThreatFeed).where(ThreatFeed.organization_id == ctx.organization_id)
        )
    ).scalars().all()
    return [
        {
            "id": str(f.id),
            "name": f.name,
            "feed_type": f.feed_type,
            "source_url": f.source_url,
            "enabled": f.enabled,
            "last_synced_at": f.last_synced_at,
            "last_status": f.last_status,
            "indicator_count": f.indicator_count,
        }
        for f in rows
    ]


@intel_router.post("/feeds", status_code=status.HTTP_201_CREATED)
async def create_feed(
    payload: ThreatFeedCreateRequest,
    ctx: AuthContext = Depends(require_permission("threats:write")),
    db: AsyncSession = Depends(get_db_session),
):
    if payload.source_url:
        try:
            validate_outbound_url(payload.source_url)
        except SSRFBlockedError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    enc_auth = None
    if payload.auth_header_name and payload.auth_header_value:
        enc_auth = EnvelopeCrypto().encrypt_json(
            {"header_name": payload.auth_header_name, "header_value": payload.auth_header_value},
            aad=str(ctx.organization_id),
        )
    feed = ThreatFeed(
        organization_id=ctx.organization_id,
        name=payload.name,
        feed_type=payload.feed_type,
        source_url=payload.source_url,
        auth_header_encrypted=enc_auth,
        poll_interval_minutes=payload.poll_interval_minutes,
    )
    db.add(feed)
    await db.flush()
    return {"id": str(feed.id), "name": feed.name, "last_status": feed.last_status}


@intel_router.post("/feeds/{feed_id}/sync")
async def sync_feed_now(
    feed_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permission("threats:write")),
    db: AsyncSession = Depends(get_db_session),
):
    feed = (
        await db.execute(
            select(ThreatFeed).where(
                ThreatFeed.id == feed_id,
                ThreatFeed.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if feed is None:
        raise HTTPException(status_code=404, detail="Threat feed not found.")
    try:
        count = await ThreatIntelEngine().sync_feed(db, feed)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Feed sync failed: {exc}") from exc
    return {"synced_indicators": count, "status": feed.last_status}


@intel_router.get("/indicators")
async def list_indicators(
    ctx: AuthContext = Depends(require_permission("threats:read")),
    db: AsyncSession = Depends(get_db_session),
):
    rows = (
        await db.execute(
            select(ThreatIndicator)
            .where(ThreatIndicator.organization_id == ctx.organization_id)
            .order_by(desc(ThreatIndicator.created_at))
        )
    ).scalars().all()
    return [
        {
            "id": str(i.id),
            "indicator_type": i.indicator_type,
            "indicator_value": i.indicator_value,
            "source_name": i.source_name,
            "confidence": i.confidence,
            "severity": i.severity,
            "tags": i.tags,
            "expires_at": i.expires_at,
            "is_false_positive": i.is_false_positive,
            "false_positive_reason": i.false_positive_reason,
        }
        for i in rows
    ]


@intel_router.post("/indicators", status_code=status.HTTP_201_CREATED)
async def add_indicator(
    payload: ThreatIndicatorCreateRequest,
    ctx: AuthContext = Depends(require_permission("threats:write")),
    db: AsyncSession = Depends(get_db_session),
):
    expires_at = (
        utcnow() + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days
        else None
    )
    ind = ThreatIndicator(
        organization_id=ctx.organization_id,
        indicator_type=payload.indicator_type,
        indicator_value=payload.indicator_value.strip(),
        source_name=payload.source_name,
        confidence=payload.confidence,
        severity=payload.severity,
        description=payload.description,
        tags=payload.tags,
        expires_at=expires_at,
    )
    db.add(ind)
    await db.flush()
    return {"id": str(ind.id), "indicator_value": ind.indicator_value}


@intel_router.patch("/indicators/{indicator_id}")
async def update_indicator_fp(
    indicator_id: uuid.UUID,
    payload: ThreatIndicatorUpdateRequest,
    ctx: AuthContext = Depends(require_permission("threats:write")),
    db: AsyncSession = Depends(get_db_session),
):
    ind = (
        await db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.id == indicator_id,
                ThreatIndicator.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if ind is None:
        raise HTTPException(status_code=404, detail="Indicator not found.")
    ind.is_false_positive = payload.is_false_positive
    ind.false_positive_reason = payload.false_positive_reason
    await db.flush()
    return {"id": str(ind.id), "is_false_positive": ind.is_false_positive}
