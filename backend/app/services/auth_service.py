"""Authentication, multi-tenant registration, MFA, session rotation, and OIDC helpers."""

from __future__ import annotations

import re
import uuid
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import (
    EnvelopeCrypto,
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_recovery_codes,
    generate_secure_token,
    generate_totp_secret,
    get_totp_provisioning_uri,
    hash_password,
    hash_token,
    verify_password,
    verify_totp_code,
)
from app.db.base import utcnow
from app.db.models import (
    AuthToken,
    Organization,
    OrganizationMember,
    OrganizationSettings,
    Role,
    User,
    UserSession,
)
from app.services.audit_service import record_audit_event
from app.services.rbac import ROLE_OWNER, ensure_rbac_seeded


class AuthenticationError(ValueError):
    """Raised on invalid credentials, expired tokens, or MFA challenges."""


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
    return f"{base[:64]}-{uuid.uuid4().hex[:6]}"


class AuthService:
    """Handles user lifecycle, session tokens, email verification, password reset, and TOTP MFA."""

    async def register_organization_user(
        self,
        db: AsyncSession,
        *,
        email: str,
        password: str,
        full_name: str,
        organization_name: str,
        ip_address: str | None = None,
    ) -> tuple[User, Organization, str]:
        normalized_email = email.strip().lower()
        existing = (
            await db.execute(select(User).where(User.email == normalized_email))
        ).scalar_one_or_none()
        if existing is not None:
            raise ValueError("An account with this email already exists.")

        roles = await ensure_rbac_seeded(db)
        user = User(
            email=normalized_email,
            full_name=full_name.strip(),
            password_hash=hash_password(password),
            is_active=True,
            email_verified=False,
        )
        db.add(user)
        await db.flush()

        org = Organization(name=organization_name.strip(), slug=_slugify(organization_name))
        db.add(org)
        await db.flush()

        db.add(OrganizationSettings(organization_id=org.id))
        db.add(
            OrganizationMember(
                organization_id=org.id,
                user_id=user.id,
                role_id=roles[ROLE_OWNER].id,
                status="active",
            )
        )

        raw_verify_token = generate_secure_token(32)
        db.add(
            AuthToken(
                user_id=user.id,
                token_type="verify_email",
                token_hash=hash_token(raw_verify_token),
                expires_at=utcnow() + timedelta(hours=24),
            )
        )

        await record_audit_event(
            db,
            organization_id=org.id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="auth.register",
            resource_type="organization",
            resource_id=str(org.id),
            ip_address=ip_address,
            details={"organization_name": org.name},
        )
        await db.flush()
        return user, org, raw_verify_token

    async def login(
        self,
        db: AsyncSession,
        *,
        email: str,
        password: str,
        organization_id: uuid.UUID | None = None,
        mfa_code: str | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> dict:
        normalized_email = email.strip().lower()
        user = (
            await db.execute(select(User).where(User.email == normalized_email))
        ).scalar_one_or_none()
        if user is None or not user.is_active or not verify_password(password, user.password_hash):
            raise AuthenticationError("Invalid email or password.")

        if user.mfa_enabled:
            if not mfa_code:
                raise AuthenticationError("MFA_REQUIRED")
            if not self._verify_user_mfa(user, mfa_code):
                raise AuthenticationError("Invalid MFA verification code.")

        memberships = (
            await db.execute(
                select(OrganizationMember, Role, Organization)
                .join(Role, OrganizationMember.role_id == Role.id)
                .join(Organization, OrganizationMember.organization_id == Organization.id)
                .where(
                    OrganizationMember.user_id == user.id,
                    OrganizationMember.status == "active",
                    Organization.is_active.is_(True),
                )
            )
        ).all()

        if not memberships:
            raise AuthenticationError("User does not belong to any active organization.")

        selected = memberships[0]
        if organization_id is not None:
            matched = [m for m in memberships if m[2].id == organization_id]
            if not matched:
                raise AuthenticationError("User does not belong to the requested organization.")
            selected = matched[0]

        _, role, org = selected
        return await self._issue_session_tokens(
            db,
            user=user,
            organization=org,
            role_name=role.name,
            ip_address=ip_address,
            user_agent=user_agent,
        )

    async def _issue_session_tokens(
        self,
        db: AsyncSession,
        *,
        user: User,
        organization: Organization,
        role_name: str,
        ip_address: str | None,
        user_agent: str | None,
    ) -> dict:
        session_id = uuid.uuid4()
        refresh_jwt, refresh_jti, refresh_exp = create_refresh_token(
            subject=str(user.id),
            organization_id=str(organization.id),
            session_id=str(session_id),
        )
        access_jwt, _, access_exp = create_access_token(
            subject=str(user.id),
            organization_id=str(organization.id),
            role=role_name,
            session_id=str(session_id),
        )

        db.add(
            UserSession(
                id=session_id,
                user_id=user.id,
                organization_id=organization.id,
                refresh_jti_hash=hash_token(refresh_jti),
                ip_address=ip_address,
                user_agent=user_agent,
                expires_at=refresh_exp,
            )
        )
        user.last_login_at = utcnow()
        await record_audit_event(
            db,
            organization_id=organization.id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="auth.login",
            resource_type="user_session",
            resource_id=str(session_id),
            ip_address=ip_address,
            user_agent=user_agent,
        )
        await db.flush()
        return {
            "access_token": access_jwt,
            "refresh_token": refresh_jwt,
            "token_type": "bearer",
            "expires_at": access_exp,
            "user": user,
            "organization": organization,
            "role": role_name,
            "session_id": session_id,
        }

    async def refresh_session(self, db: AsyncSession, *, refresh_token: str) -> dict:
        try:
            payload = decode_token(refresh_token, expected_type="refresh")
        except Exception as exc:
            raise AuthenticationError("Invalid or expired refresh token.") from exc

        session_id = uuid.UUID(payload["sid"])
        sess = (
            await db.execute(select(UserSession).where(UserSession.id == session_id))
        ).scalar_one_or_none()
        if sess is None or sess.revoked_at is not None or sess.expires_at <= utcnow():
            raise AuthenticationError("Session expired or revoked.")
        if sess.refresh_jti_hash != hash_token(payload["jti"]):
            # Possible refresh token reuse — commit revocation before raising so the
            # route's HTTP 401 exception rollback does not undo session termination.
            sess.revoked_at = utcnow()
            await db.commit()
            raise AuthenticationError("Refresh token replay detected; session revoked.")

        user = (await db.execute(select(User).where(User.id == sess.user_id))).scalar_one()
        org = (await db.execute(select(Organization).where(Organization.id == sess.organization_id))).scalar_one()
        member_row = (
            await db.execute(
                select(OrganizationMember, Role)
                .join(Role, OrganizationMember.role_id == Role.id)
                .where(
                    OrganizationMember.organization_id == org.id,
                    OrganizationMember.user_id == user.id,
                )
            )
        ).first()
        if not member_row:
            raise AuthenticationError("Membership no longer active.")

        _, role = member_row
        new_refresh, new_jti, new_refresh_exp = create_refresh_token(
            subject=str(user.id),
            organization_id=str(org.id),
            session_id=str(sess.id),
        )
        new_access, _, new_access_exp = create_access_token(
            subject=str(user.id),
            organization_id=str(org.id),
            role=role.name,
            session_id=str(sess.id),
        )
        sess.refresh_jti_hash = hash_token(new_jti)
        sess.expires_at = new_refresh_exp
        await db.flush()
        return {
            "access_token": new_access,
            "refresh_token": new_refresh,
            "token_type": "bearer",
            "expires_at": new_access_exp,
            "user": user,
            "organization": org,
            "role": role.name,
            "session_id": sess.id,
        }

    async def logout_session(self, db: AsyncSession, *, session_id: uuid.UUID) -> None:
        sess = (
            await db.execute(select(UserSession).where(UserSession.id == session_id))
        ).scalar_one_or_none()
        if sess and sess.revoked_at is None:
            sess.revoked_at = utcnow()
            await db.flush()

    async def verify_email_token(self, db: AsyncSession, *, token: str) -> User:
        rec = (
            await db.execute(
                select(AuthToken).where(
                    AuthToken.token_hash == hash_token(token),
                    AuthToken.token_type == "verify_email",
                    AuthToken.used_at.is_(None),
                    AuthToken.expires_at > utcnow(),
                )
            )
        ).scalar_one_or_none()
        if rec is None:
            raise AuthenticationError("Invalid or expired email verification token.")
        rec.used_at = utcnow()
        user = (await db.execute(select(User).where(User.id == rec.user_id))).scalar_one()
        user.email_verified = True
        await db.flush()
        return user

    async def request_password_reset(self, db: AsyncSession, *, email: str) -> str | None:
        user = (
            await db.execute(select(User).where(User.email == email.strip().lower()))
        ).scalar_one_or_none()
        if user is None:
            return None
        raw = generate_secure_token(32)
        db.add(
            AuthToken(
                user_id=user.id,
                token_type="reset_password",
                token_hash=hash_token(raw),
                expires_at=utcnow() + timedelta(hours=2),
            )
        )
        await db.flush()
        return raw

    async def confirm_password_reset(
        self, db: AsyncSession, *, token: str, new_password: str
    ) -> User:
        rec = (
            await db.execute(
                select(AuthToken).where(
                    AuthToken.token_hash == hash_token(token),
                    AuthToken.token_type == "reset_password",
                    AuthToken.used_at.is_(None),
                    AuthToken.expires_at > utcnow(),
                )
            )
        ).scalar_one_or_none()
        if rec is None:
            raise AuthenticationError("Invalid or expired password reset token.")
        rec.used_at = utcnow()
        user = (await db.execute(select(User).where(User.id == rec.user_id))).scalar_one()
        user.password_hash = hash_password(new_password)

        # Revoke all active sessions after password reset
        sessions = (
            await db.execute(
                select(UserSession).where(
                    UserSession.user_id == user.id, UserSession.revoked_at.is_(None)
                )
            )
        ).scalars().all()
        now = utcnow()
        for s in sessions:
            s.revoked_at = now
        await db.flush()
        return user

    async def setup_totp_mfa(self, db: AsyncSession, *, user: User) -> dict:
        secret = generate_totp_secret()
        recovery = generate_recovery_codes()
        user.mfa_secret_encrypted = EnvelopeCrypto().encrypt_json(
            {"secret": secret}, aad=str(user.id)
        )
        user.mfa_recovery_codes_hash = [hash_token(code) for code in recovery]
        await db.flush()
        return {
            "secret": secret,
            "provisioning_uri": get_totp_provisioning_uri(secret, user.email),
            "recovery_codes": recovery,
        }

    async def enable_totp_mfa(self, db: AsyncSession, *, user: User, code: str) -> bool:
        if not user.mfa_secret_encrypted:
            raise AuthenticationError("MFA setup has not been initiated.")
        secret = EnvelopeCrypto().decrypt_json(
            user.mfa_secret_encrypted, aad=str(user.id)
        )["secret"]
        if not verify_totp_code(secret, code):
            return False
        user.mfa_enabled = True
        await db.flush()
        return True

    @staticmethod
    def _verify_user_mfa(user: User, code: str) -> bool:
        if user.mfa_secret_encrypted:
            secret = EnvelopeCrypto().decrypt_json(
                user.mfa_secret_encrypted, aad=str(user.id)
            )["secret"]
            if verify_totp_code(secret, code):
                return True
        code_hash = hash_token(code.strip().upper())
        if code_hash in (user.mfa_recovery_codes_hash or []):
            user.mfa_recovery_codes_hash = [
                h for h in user.mfa_recovery_codes_hash if h != code_hash
            ]
            return True
        return False
