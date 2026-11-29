"""Organization members, role management, and active sessions endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permission
from app.core.security import hash_password
from app.db.models import OrganizationMember, Role, User, UserSession
from app.db.session import get_db_session
from app.schemas.models import MemberInviteRequest, MemberRoleUpdateRequest
from app.services.audit_service import record_audit_event
from app.services.rbac import ensure_rbac_seeded

router = APIRouter(prefix="/organizations", tags=["Organizations"])


@router.get("/members")
async def list_members(
    ctx: AuthContext = Depends(require_permission("org:read")),
    db: AsyncSession = Depends(get_db_session),
):
    rows = (
        await db.execute(
            select(OrganizationMember, User, Role)
            .join(User, OrganizationMember.user_id == User.id)
            .join(Role, OrganizationMember.role_id == Role.id)
            .where(OrganizationMember.organization_id == ctx.organization_id)
        )
    ).all()
    return [
        {
            "member_id": str(m.id),
            "user_id": str(u.id),
            "email": u.email,
            "full_name": u.full_name,
            "role": r.name,
            "status": m.status,
            "mfa_enabled": u.mfa_enabled,
            "last_login_at": u.last_login_at,
        }
        for m, u, r in rows
    ]


@router.post("/members", status_code=status.HTTP_201_CREATED)
async def add_member(
    payload: MemberInviteRequest,
    ctx: AuthContext = Depends(require_permission("org:manage")),
    db: AsyncSession = Depends(get_db_session),
):
    roles = await ensure_rbac_seeded(db)
    email_clean = payload.email.strip().lower()
    user = (await db.execute(select(User).where(User.email == email_clean))).scalar_one_or_none()
    if user is None:
        user = User(
            email=email_clean,
            full_name=payload.full_name.strip(),
            password_hash=hash_password(payload.password),
            is_active=True,
            email_verified=True,
        )
        db.add(user)
        await db.flush()

    existing = (
        await db.execute(
            select(OrganizationMember).where(
                OrganizationMember.organization_id == ctx.organization_id,
                OrganizationMember.user_id == user.id,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User is already a member.")

    member = OrganizationMember(
        organization_id=ctx.organization_id,
        user_id=user.id,
        role_id=roles[payload.role_name].id,
        status="active",
    )
    db.add(member)
    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="organization.member_added",
        resource_type="organization_member",
        resource_id=str(user.id),
        details={"member_email": user.email, "role": payload.role_name},
    )
    await db.flush()
    return {"member_id": str(member.id), "email": user.email, "role": payload.role_name}


@router.patch("/members/{member_id}")
async def update_member_role(
    member_id: uuid.UUID,
    payload: MemberRoleUpdateRequest,
    ctx: AuthContext = Depends(require_permission("org:manage")),
    db: AsyncSession = Depends(get_db_session),
):
    roles = await ensure_rbac_seeded(db)
    member = (
        await db.execute(
            select(OrganizationMember).where(
                OrganizationMember.id == member_id,
                OrganizationMember.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if member is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found.")
    member.role_id = roles[payload.role_name].id
    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="organization.member_role_updated",
        resource_type="organization_member",
        resource_id=str(member.id),
        details={"role": payload.role_name},
    )
    return {"member_id": str(member.id), "role": payload.role_name}


@router.get("/sessions")
async def list_sessions(
    ctx: AuthContext = Depends(require_permission("org:read")),
    db: AsyncSession = Depends(get_db_session),
):
    rows = (
        await db.execute(
            select(UserSession).where(
                UserSession.organization_id == ctx.organization_id,
                UserSession.user_id == ctx.user.id,
            )
        )
    ).scalars().all()
    return [
        {
            "id": str(s.id),
            "ip_address": s.ip_address,
            "user_agent": s.user_agent,
            "expires_at": s.expires_at,
            "revoked_at": s.revoked_at,
            "current": s.id == ctx.session_id,
        }
        for s in rows
    ]
