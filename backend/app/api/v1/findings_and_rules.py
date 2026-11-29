"""Security findings, evidence, and custom detection rule routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permission
from app.db.base import utcnow
from app.db.models import Finding, FindingEvidence, SecurityRule
from app.db.session import get_db_session
from app.engines.detection.runner import ensure_builtin_rules_seeded
from app.schemas.models import (
    CustomRuleCreateRequest,
    FindingResponse,
    FindingUpdateRequest,
)
from app.services.audit_service import record_audit_event

findings_router = APIRouter(prefix="/findings", tags=["Findings"])
rules_router = APIRouter(prefix="/rules", tags=["Detection Rules"])


@findings_router.get("")
async def list_findings(
    severity: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    provider: str | None = Query(default=None),
    risk_category: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require_permission("findings:read")),
    db: AsyncSession = Depends(get_db_session),
):
    stmt = select(Finding).where(Finding.organization_id == ctx.organization_id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if status_filter:
        stmt = stmt.where(Finding.status == status_filter)
    if provider:
        stmt = stmt.where(Finding.provider == provider)
    if risk_category:
        stmt = stmt.where(Finding.risk_category == risk_category)
    if search:
        stmt = stmt.where(
            or_(
                Finding.title.ilike(f"%{search}%"),
                Finding.rule_code.ilike(f"%{search}%"),
                Finding.description.ilike(f"%{search}%"),
            )
        )

    total = (await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one()
    items = (
        await db.execute(stmt.order_by(desc(Finding.risk_score)).limit(limit).offset(offset))
    ).scalars().all()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [FindingResponse.model_validate(f) for f in items],
    }


@findings_router.get("/{finding_id}", response_model=FindingResponse)
async def get_finding(
    finding_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permission("findings:read")),
    db: AsyncSession = Depends(get_db_session),
):
    finding = (
        await db.execute(
            select(Finding).where(
                Finding.id == finding_id,
                Finding.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    return finding


@findings_router.patch("/{finding_id}", response_model=FindingResponse)
async def update_finding(
    finding_id: uuid.UUID,
    payload: FindingUpdateRequest,
    ctx: AuthContext = Depends(require_permission("findings:write")),
    db: AsyncSession = Depends(get_db_session),
):
    finding = (
        await db.execute(
            select(Finding).where(
                Finding.id == finding_id,
                Finding.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    finding.status = payload.status
    finding.suppression_reason = payload.suppression_reason
    if payload.status == "resolved":
        finding.resolved_at = utcnow()

    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="finding.status_updated",
        resource_type="finding",
        resource_id=str(finding.id),
        details={"status": payload.status, "reason": payload.suppression_reason},
    )
    await db.flush()
    return finding


@findings_router.get("/{finding_id}/evidence")
async def get_finding_evidence(
    finding_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permission("findings:read")),
    db: AsyncSession = Depends(get_db_session),
):
    finding = (
        await db.execute(
            select(Finding).where(
                Finding.id == finding_id,
                Finding.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    items = (
        await db.execute(
            select(FindingEvidence).where(
                FindingEvidence.finding_id == finding.id,
                FindingEvidence.organization_id == ctx.organization_id,
            )
        )
    ).scalars().all()
    return [
        {
            "id": str(ev.id),
            "evidence_type": ev.evidence_type,
            "summary": ev.summary,
            "payload": ev.payload_json,
            "collected_at": ev.collected_at,
        }
        for ev in items
    ]


@rules_router.get("")
async def list_rules(
    ctx: AuthContext = Depends(require_permission("rules:read")),
    db: AsyncSession = Depends(get_db_session),
):
    await ensure_builtin_rules_seeded(db)
    rows = (
        await db.execute(
            select(SecurityRule).where(
                or_(
                    SecurityRule.organization_id.is_(None),
                    SecurityRule.organization_id == ctx.organization_id,
                )
            )
        )
    ).scalars().all()
    return [
        {
            "id": str(r.id),
            "rule_code": r.rule_code,
            "name": r.name,
            "description": r.description,
            "provider": r.provider,
            "affected_resource_types": r.affected_resource_types,
            "risk_category": r.risk_category,
            "severity": r.severity,
            "evaluation_mode": r.evaluation_mode,
            "remediation_instructions": r.remediation_instructions,
            "standards_mappings": r.standards_mappings,
            "is_builtin": r.is_builtin,
            "enabled": r.enabled,
        }
        for r in rows
    ]


@rules_router.post("", status_code=status.HTTP_201_CREATED)
async def create_custom_rule(
    payload: CustomRuleCreateRequest,
    ctx: AuthContext = Depends(require_permission("rules:write")),
    db: AsyncSession = Depends(get_db_session),
):
    existing = (
        await db.execute(
            select(SecurityRule).where(
                SecurityRule.organization_id == ctx.organization_id,
                SecurityRule.rule_code == payload.rule_code,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Custom rule_code already exists.")

    rule = SecurityRule(
        organization_id=ctx.organization_id,
        rule_code=payload.rule_code,
        name=payload.name,
        description=payload.description,
        provider=payload.provider,
        affected_resource_types=payload.affected_resource_types,
        risk_category=payload.risk_category,
        severity=payload.severity,
        evaluation_mode=payload.evaluation_mode,
        condition_ast=payload.condition_ast,
        rego_policy=payload.rego_policy,
        rego_package=payload.rego_package,
        remediation_instructions=payload.remediation_instructions,
        standards_mappings=payload.standards_mappings,
        is_builtin=False,
        enabled=True,
    )
    db.add(rule)
    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="rule.custom_created",
        resource_type="security_rule",
        resource_id=payload.rule_code,
    )
    await db.flush()
    return {"id": str(rule.id), "rule_code": rule.rule_code, "enabled": rule.enabled}
