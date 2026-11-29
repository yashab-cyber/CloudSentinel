"""Controlled remediation and compliance assessment routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permission
from app.core.metrics import metrics
from app.db.models import (
    CloudAccount,
    CloudResource,
    ComplianceAssessment,
    ComplianceFramework,
    Finding,
    RemediationAction,
)
from app.db.session import get_db_session
from app.engines.compliance.engine import (
    ComplianceEngine,
    ensure_compliance_frameworks_seeded,
)
from app.engines.remediation.engine import RemediationEngine, RemediationPolicyError
from app.schemas.models import (
    ComplianceAssessRequest,
    RemediationApproveRequest,
    RemediationExecuteRequest,
    RemediationProposeRequest,
)
from app.services.audit_service import record_audit_event

remediation_router = APIRouter(prefix="/remediations", tags=["Remediation"])
compliance_router = APIRouter(prefix="/compliance", tags=["Compliance"])
_rem_engine = RemediationEngine()


@remediation_router.get("")
async def list_remediations(
    ctx: AuthContext = Depends(require_permission("remediations:read")),
    db: AsyncSession = Depends(get_db_session),
):
    rows = (
        await db.execute(
            select(RemediationAction)
            .where(RemediationAction.organization_id == ctx.organization_id)
            .order_by(desc(RemediationAction.created_at))
        )
    ).scalars().all()
    return [
        {
            "id": str(r.id),
            "cloud_account_id": str(r.cloud_account_id),
            "resource_id": str(r.resource_id) if r.resource_id else None,
            "finding_id": str(r.finding_id) if r.finding_id else None,
            "action_type": r.action_type,
            "title": r.title,
            "description": r.description,
            "impact_level": r.impact_level,
            "status": r.status,
            "dry_run": r.dry_run,
            "before_state": r.before_state,
            "proposed_after_state": r.proposed_after_state,
            "after_state": r.after_state,
            "provider_confirmation": r.provider_confirmation,
            "error_message": r.error_message,
            "executed_at": r.executed_at,
            "created_at": r.created_at,
        }
        for r in rows
    ]


@remediation_router.post("", status_code=status.HTTP_201_CREATED)
async def propose_remediation(
    payload: RemediationProposeRequest,
    ctx: AuthContext = Depends(require_permission("remediations:propose")),
    db: AsyncSession = Depends(get_db_session),
):
    acct = (
        await db.execute(
            select(CloudAccount).where(
                CloudAccount.id == payload.cloud_account_id,
                CloudAccount.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    res = (
        await db.execute(
            select(CloudResource).where(
                CloudResource.id == payload.resource_id,
                CloudResource.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if acct is None or res is None:
        raise HTTPException(status_code=404, detail="Cloud account or resource not found.")

    finding = None
    if payload.finding_id:
        finding = (
            await db.execute(
                select(Finding).where(
                    Finding.id == payload.finding_id,
                    Finding.organization_id == ctx.organization_id,
                )
            )
        ).scalar_one_or_none()

    try:
        action = await _rem_engine.propose(
            db,
            organization_id=ctx.organization_id,
            cloud_account=acct,
            resource=res,
            action_type=payload.action_type,
            requested_by=ctx.user,
            finding=finding,
            dry_run=payload.dry_run,
            parameters=payload.parameters,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="remediation.proposed",
        resource_type="remediation_action",
        resource_id=str(action.id),
        details={"action_type": action.action_type, "dry_run": action.dry_run},
    )
    return {
        "id": str(action.id),
        "status": action.status,
        "title": action.title,
        "impact_level": action.impact_level,
        "before_state": action.before_state,
        "proposed_after_state": action.proposed_after_state,
    }


@remediation_router.post("/{remediation_id}/approve")
async def approve_remediation(
    remediation_id: uuid.UUID,
    payload: RemediationApproveRequest,
    ctx: AuthContext = Depends(require_permission("remediations:approve")),
    db: AsyncSession = Depends(get_db_session),
):
    action = (
        await db.execute(
            select(RemediationAction).where(
                RemediationAction.id == remediation_id,
                RemediationAction.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if action is None:
        raise HTTPException(status_code=404, detail="Remediation action not found.")

    try:
        updated = await _rem_engine.approve(
            db,
            action=action,
            approver=ctx.user,
            decision=payload.decision,
            justification=payload.justification,
            is_emergency=payload.is_emergency,
        )
    except RemediationPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action=f"remediation.{payload.decision}",
        resource_type="remediation_action",
        resource_id=str(updated.id),
        details={"justification": payload.justification, "is_emergency": payload.is_emergency},
    )
    return {"id": str(updated.id), "status": updated.status}


@remediation_router.post("/{remediation_id}/execute")
async def execute_remediation(
    remediation_id: uuid.UUID,
    payload: RemediationExecuteRequest,
    ctx: AuthContext = Depends(require_permission("remediations:execute")),
    db: AsyncSession = Depends(get_db_session),
):
    action = (
        await db.execute(
            select(RemediationAction).where(
                RemediationAction.id == remediation_id,
                RemediationAction.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if action is None:
        raise HTTPException(status_code=404, detail="Remediation action not found.")

    try:
        updated = await _rem_engine.execute(
            db,
            action=action,
            executor=ctx.user,
            dry_run=payload.dry_run,
            parameters=payload.parameters,
        )
    except RemediationPolicyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="remediation.executed",
        resource_type="remediation_action",
        resource_id=str(updated.id),
        status="success" if updated.status in ("executed", "dry_run_completed") else "failed",
        details={"status": updated.status, "dry_run": updated.dry_run},
    )
    metrics.inc_counter(
        "cloudsentinel_remediations_total",
        labels={"status": updated.status, "dry_run": str(updated.dry_run).lower()},
    )
    return {
        "id": str(updated.id),
        "status": updated.status,
        "dry_run": updated.dry_run,
        "after_state": updated.after_state,
        "provider_confirmation": updated.provider_confirmation,
        "error_message": updated.error_message,
    }


@remediation_router.post("/{remediation_id}/rollback")
async def rollback_remediation(
    remediation_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permission("remediations:execute")),
    db: AsyncSession = Depends(get_db_session),
):
    action = (
        await db.execute(
            select(RemediationAction).where(
                RemediationAction.id == remediation_id,
                RemediationAction.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if action is None:
        raise HTTPException(status_code=404, detail="Remediation action not found.")

    try:
        updated = await _rem_engine.rollback(db, action=action, actor=ctx.user)
    except RemediationPolicyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="remediation.rolled_back",
        resource_type="remediation_action",
        resource_id=str(updated.id),
    )
    return {"id": str(updated.id), "status": updated.status, "error_message": updated.error_message}


@compliance_router.get("/frameworks")
async def list_frameworks(
    ctx: AuthContext = Depends(require_permission("compliance:read")),
    db: AsyncSession = Depends(get_db_session),
):
    fws = await ensure_compliance_frameworks_seeded(db)
    return [
        {"id": str(f.id), "code": f.code, "name": f.name, "version": f.version, "description": f.description}
        for f in fws
    ]


@compliance_router.post("/assess", status_code=status.HTTP_201_CREATED)
async def assess_compliance(
    payload: ComplianceAssessRequest,
    ctx: AuthContext = Depends(require_permission("compliance:assess")),
    db: AsyncSession = Depends(get_db_session),
):
    res = await ComplianceEngine().assess_framework(
        db,
        organization_id=ctx.organization_id,
        framework_code=payload.framework_code,
        cloud_account_id=payload.cloud_account_id,
    )
    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="compliance.assessed",
        resource_type="compliance_assessment",
        resource_id=str(res.id),
        details={"framework": payload.framework_code, "score": res.overall_score},
    )
    return {
        "id": str(res.id),
        "framework_code": payload.framework_code,
        "overall_score": res.overall_score,
        "passed_controls": res.passed_controls,
        "failed_controls": res.failed_controls,
        "partial_controls": res.partial_controls,
        "not_assessed_controls": res.not_assessed_controls,
        "control_results": res.control_results_json,
        "disclaimer": res.disclaimer,
        "assessed_at": res.assessed_at,
    }


@compliance_router.get("/assessments")
async def list_assessments(
    ctx: AuthContext = Depends(require_permission("compliance:read")),
    db: AsyncSession = Depends(get_db_session),
):
    rows = (
        await db.execute(
            select(ComplianceAssessment, ComplianceFramework)
            .join(ComplianceFramework, ComplianceAssessment.framework_id == ComplianceFramework.id)
            .where(ComplianceAssessment.organization_id == ctx.organization_id)
            .order_by(desc(ComplianceAssessment.assessed_at))
            .limit(50)
        )
    ).all()
    return [
        {
            "id": str(a.id),
            "framework_code": fw.code,
            "framework_name": fw.name,
            "overall_score": a.overall_score,
            "passed_controls": a.passed_controls,
            "failed_controls": a.failed_controls,
            "partial_controls": a.partial_controls,
            "not_assessed_controls": a.not_assessed_controls,
            "control_results": a.control_results_json,
            "disclaimer": a.disclaimer,
            "assessed_at": a.assessed_at,
        }
        for a, fw in rows
    ]
