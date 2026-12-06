"""Cloud accounts, credential encryption/rotation/revocation, validation, and scan triggers."""

from __future__ import annotations

import logging
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.cloud.base import CloudCredentialValidationError
from app.adapters.cloud.demo import DemoCloudAdapter
from app.adapters.cloud.registry import get_cloud_adapter
from app.api.deps import AuthContext, require_permission
from app.core.config import get_settings
from app.core.security import EnvelopeCrypto
from app.db.base import utcnow
from app.db.models import CloudAccount, CloudCredential, ThreatIndicator
from app.db.session import get_db_session
from app.schemas.models import (
    CloudAccountCreateRequest,
    CloudAccountResponse,
    CloudCredentialRotateRequest,
)
from app.services.audit_service import record_audit_event
from app.services.scan_orchestrator import ScanOrchestrator

router = APIRouter(prefix="/cloud-accounts", tags=["Cloud Accounts"])
logger = logging.getLogger(__name__)


async def _run_local_background_scan(account_id: str) -> None:
    """Execute async background scan with transient retries."""
    from app.workers.tasks import run_cloud_account_scan_background

    await run_cloud_account_scan_background(account_id)


@router.get("", response_model=list[CloudAccountResponse])
async def list_cloud_accounts(
    provider: str | None = Query(default=None),
    ctx: AuthContext = Depends(require_permission("cloud:read")),
    db: AsyncSession = Depends(get_db_session),
):
    stmt = select(CloudAccount).where(CloudAccount.organization_id == ctx.organization_id)
    if provider:
        stmt = stmt.where(CloudAccount.provider == provider)
    return (await db.execute(stmt)).scalars().all()


@router.post("", response_model=CloudAccountResponse, status_code=status.HTTP_201_CREATED)
async def connect_cloud_account(
    payload: CloudAccountCreateRequest,
    ctx: AuthContext = Depends(require_permission("cloud:write")),
    db: AsyncSession = Depends(get_db_session),
):
    adapter = get_cloud_adapter(payload.provider)
    creds_payload = dict(payload.credentials)
    creds_payload.setdefault("auth_mode", payload.auth_mode)

    try:
        adapter.validate_credential_policy(creds_payload)
    except CloudCredentialValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    existing = (
        await db.execute(
            select(CloudAccount).where(
                CloudAccount.organization_id == ctx.organization_id,
                CloudAccount.provider == payload.provider,
                CloudAccount.account_identifier == payload.account_identifier,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cloud account identifier already connected for this provider.",
        )

    account = CloudAccount(
        organization_id=ctx.organization_id,
        name=payload.name,
        provider=payload.provider,
        account_identifier=payload.account_identifier,
        auth_mode=payload.auth_mode,
        access_mode=payload.access_mode,
        regions=payload.regions,
        status="pending_validation",
    )
    db.add(account)
    await db.flush()

    crypto = EnvelopeCrypto()
    encrypted = crypto.encrypt_json(creds_payload, aad=str(ctx.organization_id))
    db.add(
        CloudCredential(
            organization_id=ctx.organization_id,
            cloud_account_id=account.id,
            credential_type=payload.auth_mode,
            encrypted_payload=encrypted,
            key_version=get_settings().credential_key_version,
            is_active=True,
        )
    )

    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="cloud_account.created",
        resource_type="cloud_account",
        resource_id=str(account.id),
        ip_address=ctx.client_ip,
        details={
            "provider": payload.provider,
            "account_identifier": payload.account_identifier,
            "access_mode": payload.access_mode,
        },
    )
    await db.flush()
    return account


@router.post("/demo-target", status_code=status.HTTP_201_CREATED)
async def launch_demo_cloud_target(
    reset: bool = Query(default=False, description="Reset simulated demo cloud state back to vulnerable baseline"),
    enable_remediation: bool = Query(
        default=False,
        description="Set demo account access_mode to read_write for testing sandbox remediation",
    ),
    ctx: AuthContext = Depends(require_permission("cloud:write")),
    db: AsyncSession = Depends(get_db_session),
):
    """Provision/refresh and immediately scan a realistic Demo Sandbox Cloud Target."""
    from app.services.rbac import role_has_permission

    if not role_has_permission(ctx.role_name, "cloud:scan"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permission 'cloud:scan' required for role '{ctx.role_name}'.",
        )
    account_identifier = f"demo-{str(ctx.organization_id)[:8]}"
    desired_access_mode = "read_write" if enable_remediation else "read_only"

    account = (
        await db.execute(
            select(CloudAccount).where(
                CloudAccount.organization_id == ctx.organization_id,
                CloudAccount.provider == "demo",
                CloudAccount.account_identifier == account_identifier,
            )
        )
    ).scalar_one_or_none()

    if reset:
        DemoCloudAdapter.reset_state(account_identifier)

    if account is None:
        account = CloudAccount(
            organization_id=ctx.organization_id,
            name="Demo Sandbox Cloud Target",
            provider="demo",
            account_identifier=account_identifier,
            auth_mode="demo_sandbox",
            access_mode=desired_access_mode,
            regions=["us-east-1", "us-west-2"],
            status="pending_validation",
        )
        db.add(account)
        await db.flush()

        encrypted = EnvelopeCrypto().encrypt_json(
            {"auth_mode": "demo_sandbox", "sandbox": True},
            aad=str(ctx.organization_id),
        )
        db.add(
            CloudCredential(
                organization_id=ctx.organization_id,
                cloud_account_id=account.id,
                credential_type="demo_sandbox",
                encrypted_payload=encrypted,
                key_version=get_settings().credential_key_version,
                is_active=True,
            )
        )
        await db.flush()
    elif enable_remediation and account.access_mode != "read_write":
        account.access_mode = "read_write"

    # Seed matching IOC for the simulated attack chain if not already registered
    existing_ioc = (
        await db.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.organization_id == ctx.organization_id,
                ThreatIndicator.indicator_type == "ip",
                ThreatIndicator.indicator_value == "198.51.100.77",
            )
        )
    ).scalar_one_or_none()
    if existing_ioc is None:
        db.add(
            ThreatIndicator(
                organization_id=ctx.organization_id,
                indicator_type="ip",
                indicator_value="198.51.100.77",
                source_name="Demo Sandbox Threat Feed",
                confidence=0.95,
                severity="critical",
                description="Simulated suspicious TOR exit IP used in demo attack telemetry.",
                tags=["demo", "tor-exit", "credential-abuse"],
            )
        )
        await db.flush()

    summary = await ScanOrchestrator().scan_cloud_account(db, account)
    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="cloud_account.demo_target_scanned",
        resource_type="cloud_account",
        resource_id=str(account.id),
        ip_address=ctx.client_ip,
        details={
            "reset": reset,
            "discovered_assets": summary.discovered_assets,
            "open_findings": summary.open_findings,
            "incidents_correlated": summary.incidents_correlated,
        },
    )
    await db.flush()
    return {
        "account": CloudAccountResponse.model_validate(account),
        "scan": {
            "cloud_account_id": str(summary.cloud_account_id),
            "status": summary.status,
            "discovered_assets": summary.discovered_assets,
            "created_assets": summary.created_assets,
            "updated_assets": summary.updated_assets,
            "events_ingested": summary.events_ingested,
            "anomalous_events": summary.anomalous_events,
            "open_findings": summary.open_findings,
            "resolved_findings": summary.resolved_findings,
            "incidents_correlated": summary.incidents_correlated,
            "posture_score": summary.posture_score,
        },
    }


@router.get("/{account_id}", response_model=CloudAccountResponse)
async def get_cloud_account(
    account_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permission("cloud:read")),
    db: AsyncSession = Depends(get_db_session),
):
    acct = (
        await db.execute(
            select(CloudAccount).where(
                CloudAccount.id == account_id,
                CloudAccount.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if acct is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cloud account not found.")
    return acct


@router.post("/{account_id}/validate")
async def validate_cloud_account(
    account_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permission("cloud:write")),
    db: AsyncSession = Depends(get_db_session),
):
    acct = (
        await db.execute(
            select(CloudAccount).where(
                CloudAccount.id == account_id,
                CloudAccount.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if acct is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cloud account not found.")

    cred = (
        await db.execute(
            select(CloudCredential).where(
                CloudCredential.cloud_account_id == acct.id,
                CloudCredential.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()
    if cred is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No active credentials.")

    creds_dict = EnvelopeCrypto().decrypt_json(
        cred.encrypted_payload, aad=str(ctx.organization_id)
    )
    adapter = get_cloud_adapter(acct.provider)
    res = await adapter.validate_connection(
        acct.account_identifier, creds_dict, regions=acct.regions or None
    )
    acct.status = res.status
    acct.health_message = res.message
    acct.granted_permissions = res.granted_permissions
    acct.last_validated_at = utcnow()
    await db.flush()
    return {
        "valid": res.valid,
        "status": res.status,
        "message": res.message,
        "granted_permissions": res.granted_permissions,
        "missing_permissions": res.missing_permissions,
        "identity": res.identity_arn_or_id,
    }


@router.post("/{account_id}/scan")
async def trigger_cloud_account_scan(
    account_id: uuid.UUID,
    background_tasks: BackgroundTasks,
    async_mode: bool = Query(
        default=False,
        description="Dispatch scan asynchronously via built-in FastAPI background worker",
    ),
    ctx: AuthContext = Depends(require_permission("cloud:scan")),
    db: AsyncSession = Depends(get_db_session),
):
    acct = (
        await db.execute(
            select(CloudAccount).where(
                CloudAccount.id == account_id,
                CloudAccount.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if acct is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cloud account not found.")

    if async_mode:
        task_id = f"bg-{uuid.uuid4().hex[:12]}"
        await record_audit_event(
            db,
            organization_id=ctx.organization_id,
            actor_user_id=ctx.user.id,
            actor_email=ctx.user.email,
            action="cloud_account.scan_queued",
            resource_type="cloud_account",
            resource_id=str(acct.id),
            details={"task_id": task_id},
        )
        # Release SQLite write lock before running background task coroutine.
        await db.commit()
        background_tasks.add_task(_run_local_background_scan, str(acct.id))
        return {
            "cloud_account_id": str(acct.id),
            "status": "queued",
            "task_id": task_id,
        }

    try:
        summary = await ScanOrchestrator().scan_cloud_account(db, acct)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="cloud_account.scanned",
        resource_type="cloud_account",
        resource_id=str(acct.id),
        details={"discovered_assets": summary.discovered_assets, "open_findings": summary.open_findings},
    )
    return {
        "cloud_account_id": str(summary.cloud_account_id),
        "status": summary.status,
        "discovered_assets": summary.discovered_assets,
        "created_assets": summary.created_assets,
        "updated_assets": summary.updated_assets,
        "events_ingested": summary.events_ingested,
        "anomalous_events": summary.anomalous_events,
        "open_findings": summary.open_findings,
        "resolved_findings": summary.resolved_findings,
        "incidents_correlated": summary.incidents_correlated,
        "posture_score": summary.posture_score,
    }


@router.post("/{account_id}/rotate-credentials")
async def rotate_cloud_credentials(
    account_id: uuid.UUID,
    payload: CloudCredentialRotateRequest,
    ctx: AuthContext = Depends(require_permission("cloud:write")),
    db: AsyncSession = Depends(get_db_session),
):
    acct = (
        await db.execute(
            select(CloudAccount).where(
                CloudAccount.id == account_id,
                CloudAccount.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if acct is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cloud account not found.")

    adapter = get_cloud_adapter(acct.provider)
    creds_payload = dict(payload.credentials)
    creds_payload.setdefault("auth_mode", acct.auth_mode)
    try:
        adapter.validate_credential_policy(creds_payload)
    except CloudCredentialValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    now = utcnow()
    existing_creds = (
        await db.execute(
            select(CloudCredential).where(
                CloudCredential.cloud_account_id == acct.id,
                CloudCredential.is_active.is_(True),
            )
        )
    ).scalars().all()
    for c in existing_creds:
        c.is_active = False
        c.revoked_at = now

    encrypted = EnvelopeCrypto().encrypt_json(creds_payload, aad=str(ctx.organization_id))
    db.add(
        CloudCredential(
            organization_id=ctx.organization_id,
            cloud_account_id=acct.id,
            credential_type=acct.auth_mode,
            encrypted_payload=encrypted,
            key_version=get_settings().credential_key_version,
            is_active=True,
            rotated_at=now,
        )
    )
    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="cloud_account.credentials_rotated",
        resource_type="cloud_account",
        resource_id=str(acct.id),
    )
    return {"status": "rotated"}


@router.post("/{account_id}/revoke")
async def revoke_cloud_credentials(
    account_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permission("cloud:write")),
    db: AsyncSession = Depends(get_db_session),
):
    acct = (
        await db.execute(
            select(CloudAccount).where(
                CloudAccount.id == account_id,
                CloudAccount.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if acct is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cloud account not found.")

    now = utcnow()
    creds = (
        await db.execute(
            select(CloudCredential).where(
                CloudCredential.cloud_account_id == acct.id,
                CloudCredential.is_active.is_(True),
            )
        )
    ).scalars().all()
    for c in creds:
        c.is_active = False
        c.revoked_at = now
    acct.status = "credentials_revoked"
    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="cloud_account.credentials_revoked",
        resource_type="cloud_account",
        resource_id=str(acct.id),
    )
    return {"status": "revoked"}


@router.delete("/{account_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_cloud_account(
    account_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permission("cloud:write")),
    db: AsyncSession = Depends(get_db_session),
):
    acct = (
        await db.execute(
            select(CloudAccount).where(
                CloudAccount.id == account_id,
                CloudAccount.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if acct is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cloud account not found.")
    await record_audit_event(
        db,
        organization_id=ctx.organization_id,
        actor_user_id=ctx.user.id,
        actor_email=ctx.user.email,
        action="cloud_account.deleted",
        resource_type="cloud_account",
        resource_id=str(acct.id),
    )
    if acct.provider == "demo":
        DemoCloudAdapter.reset_state(acct.account_identifier)
    await db.delete(acct)
