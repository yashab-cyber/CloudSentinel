"""Authentication, registration, email verification, password reset, MFA, and OIDC routes."""

from __future__ import annotations

from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_auth_context
from app.core.config import get_settings
from app.db.models import OrganizationSettings
from app.db.session import get_db_session
from app.schemas.models import (
    AuthTokenResponse,
    LoginRequest,
    MFAEnableRequest,
    OrganizationSummary,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    RefreshRequest,
    RegisterRequest,
    UserSummary,
    VerifyEmailRequest,
)
from app.services.audit_service import record_audit_event
from app.services.auth_service import AuthenticationError, AuthService

router = APIRouter(prefix="/auth", tags=["Authentication"])
_auth = AuthService()


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(
    payload: RegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db_session),
):
    """Register a new user and isolated tenant organization."""
    try:
        user, org, verify_token = await _auth.register_organization_user(
            db,
            email=payload.email,
            password=payload.password,
            full_name=payload.full_name,
            organization_name=payload.organization_name,
            ip_address=request.client.host if request.client else None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    cfg = get_settings()
    resp = {
        "user": UserSummary.model_validate(user).model_dump(),
        "organization": OrganizationSummary.model_validate(org).model_dump(),
        "message": "Registration complete. Verify email before production access.",
    }
    if cfg.app_env in ("development", "test"):
        resp["verification_token_preview"] = verify_token
    return resp


@router.post("/login", response_model=AuthTokenResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db_session),
):
    """Authenticate email/password (and optional TOTP MFA) and issue rotating JWT session tokens."""
    try:
        res = await _auth.login(
            db,
            email=payload.email,
            password=payload.password,
            organization_id=payload.organization_id,
            mfa_code=payload.mfa_code,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("User-Agent"),
        )
    except AuthenticationError as exc:
        code = status.HTTP_401_UNAUTHORIZED
        if str(exc) == "MFA_REQUIRED":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="MFA code required for this account.",
                headers={"X-MFA-Required": "true"},
            ) from exc
        raise HTTPException(status_code=code, detail=str(exc)) from exc

    return AuthTokenResponse(
        access_token=res["access_token"],
        refresh_token=res["refresh_token"],
        expires_at=res["expires_at"],
        user=UserSummary.model_validate(res["user"]),
        organization=OrganizationSummary.model_validate(res["organization"]),
        role=res["role"],
    )


@router.post("/refresh", response_model=AuthTokenResponse)
async def refresh_token(
    payload: RefreshRequest,
    db: AsyncSession = Depends(get_db_session),
):
    """Rotate refresh token and issue a fresh short-lived access token."""
    try:
        res = await _auth.refresh_session(db, refresh_token=payload.refresh_token)
    except AuthenticationError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    return AuthTokenResponse(
        access_token=res["access_token"],
        refresh_token=res["refresh_token"],
        expires_at=res["expires_at"],
        user=UserSummary.model_validate(res["user"]),
        organization=OrganizationSummary.model_validate(res["organization"]),
        role=res["role"],
    )


@router.post("/logout")
async def logout(
    ctx: AuthContext = Depends(get_auth_context),
    db: AsyncSession = Depends(get_db_session),
):
    """Revoke the current session immediately."""
    await _auth.logout_session(db, session_id=ctx.session_id)
    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="auth.logout",
        resource_type="user_session",
        resource_id=str(ctx.session_id),
        ip_address=ctx.client_ip,
    )
    return {"status": "logged_out"}


@router.post("/verify-email")
async def verify_email(
    payload: VerifyEmailRequest,
    db: AsyncSession = Depends(get_db_session),
):
    try:
        user = await _auth.verify_email_token(db, token=payload.token)
    except AuthenticationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"email_verified": user.email_verified, "email": user.email}


@router.post("/password-reset/request")
async def request_password_reset(
    payload: PasswordResetRequest,
    db: AsyncSession = Depends(get_db_session),
):
    token = await _auth.request_password_reset(db, email=payload.email)
    resp: dict = {"message": "If an account exists, a password reset link has been issued."}
    if token and get_settings().app_env in ("development", "test"):
        resp["reset_token_preview"] = token
    return resp


@router.post("/password-reset/confirm")
async def confirm_password_reset(
    payload: PasswordResetConfirmRequest,
    db: AsyncSession = Depends(get_db_session),
):
    try:
        await _auth.confirm_password_reset(
            db, token=payload.token, new_password=payload.new_password
        )
    except AuthenticationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"status": "password_updated"}


@router.post("/mfa/setup")
async def setup_mfa(
    ctx: AuthContext = Depends(get_auth_context),
    db: AsyncSession = Depends(get_db_session),
):
    return await _auth.setup_totp_mfa(db, user=ctx.user)


@router.post("/mfa/enable")
async def enable_mfa(
    payload: MFAEnableRequest,
    ctx: AuthContext = Depends(get_auth_context),
    db: AsyncSession = Depends(get_db_session),
):
    ok = await _auth.enable_totp_mfa(db, user=ctx.user, code=payload.code)
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP verification code.")
    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="auth.mfa_enabled",
        resource_type="user",
        resource_id=str(ctx.user.id),
    )
    return {"mfa_enabled": True}


@router.get("/me")
async def get_me(ctx: AuthContext = Depends(get_auth_context)):
    return {
        "user": UserSummary.model_validate(ctx.user),
        "organization": OrganizationSummary.model_validate(ctx.organization),
        "role": ctx.role_name,
    }


@router.get("/oidc/authorize-url")
async def get_oidc_authorize_url(
    organization_slug: str | None = None,
    db: AsyncSession = Depends(get_db_session),
):
    """Build OIDC authorization redirect URL when OIDC SSO is configured."""
    cfg = get_settings()
    issuer = cfg.oidc_issuer_url
    client_id = cfg.oidc_client_id
    redirect_uri = cfg.oidc_redirect_uri

    if organization_slug:
        row = (
            await db.execute(
                select(OrganizationSettings)
                .join(OrganizationSettings.organization)
                .where(OrganizationSettings.organization.has(slug=organization_slug))
            )
        ).scalar_one_or_none()
        if row and row.oidc_config_json:
            issuer = row.oidc_config_json.get("issuer_url", issuer)
            client_id = row.oidc_config_json.get("client_id", client_id)
            redirect_uri = row.oidc_config_json.get("redirect_uri", redirect_uri)

    if not issuer or not client_id or not redirect_uri:
        return {
            "configured": False,
            "detail": "OIDC SSO is not configured. Set OIDC_ISSUER_URL, OIDC_CLIENT_ID, and OIDC_REDIRECT_URI or organization OIDC settings.",
        }

    params = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "openid email profile",
        }
    )
    return {
        "configured": True,
        "authorize_url": f"{issuer.rstrip('/')}/authorize?{params}",
    }
