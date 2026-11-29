"""Authentication, multi-tenant context, and RBAC authorization dependencies."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import decode_token
from app.db.base import utcnow
from app.db.models import Organization, OrganizationMember, Role, User, UserSession
from app.db.session import get_db_session
from app.services.rbac import role_has_permission

_bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(slots=True)
class AuthContext:
    user: User
    organization: Organization
    organization_id: uuid.UUID
    role_name: str
    session_id: uuid.UUID
    client_ip: str | None
    user_agent: str | None


async def get_auth_context(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    db: AsyncSession = Depends(get_db_session),
) -> AuthContext:
    if creds is None or not creds.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication token.",
        )

    try:
        payload = decode_token(creds.credentials, expected_type="access")
        user_id = uuid.UUID(payload["sub"])
        org_id = uuid.UUID(payload["org_id"])
        session_id = uuid.UUID(payload["sid"])
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
        ) from exc

    sess = (
        await db.execute(
            select(UserSession).where(
                UserSession.id == session_id,
                UserSession.user_id == user_id,
                UserSession.organization_id == org_id,
            )
        )
    ).scalar_one_or_none()
    if sess is None or sess.revoked_at is not None or sess.expires_at <= utcnow():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is revoked or expired.",
        )

    row = (
        await db.execute(
            select(User, Organization, Role)
            .join(OrganizationMember, OrganizationMember.user_id == User.id)
            .join(Organization, OrganizationMember.organization_id == Organization.id)
            .join(Role, OrganizationMember.role_id == Role.id)
            .where(
                User.id == user_id,
                User.is_active.is_(True),
                Organization.id == org_id,
                Organization.is_active.is_(True),
                OrganizationMember.status == "active",
            )
        )
    ).first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User membership is inactive or not authorized for organization.",
        )

    user, org, role = row
    return AuthContext(
        user=user,
        organization=org,
        organization_id=org.id,
        role_name=role.name,
        session_id=session_id,
        client_ip=request.client.host if request.client else None,
        user_agent=request.headers.get("User-Agent"),
    )


def require_permission(permission_code: str):
    """Dependency factory enforcing backend RBAC permission checks."""

    async def _checker(ctx: AuthContext = Depends(get_auth_context)) -> AuthContext:
        if not role_has_permission(ctx.role_name, permission_code):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission '{permission_code}' required for role '{ctx.role_name}'.",
            )
        return ctx

    return _checker
