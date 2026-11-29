"""Controlled remediation engine enforcing read-only defaults, approval gates, and verification."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.cloud.registry import get_cloud_adapter
from app.core.security import EnvelopeCrypto
from app.db.base import utcnow
from app.db.models import (
    CloudAccount,
    CloudCredential,
    CloudResource,
    Finding,
    OrganizationSettings,
    RemediationAction,
    RemediationApproval,
    User,
)


class RemediationPolicyError(PermissionError):
    """Raised when remediation violates safety, authorization, or approval rules."""


class RemediationEngine:
    """Manages propose -> approve -> dry-run/execute -> verify -> rollback lifecycle."""

    async def propose(
        self,
        db: AsyncSession,
        *,
        organization_id: uuid.UUID,
        cloud_account: CloudAccount,
        resource: CloudResource,
        action_type: str,
        requested_by: User,
        finding: Finding | None = None,
        dry_run: bool = True,
        parameters: dict[str, Any] | None = None,
    ) -> RemediationAction:
        adapter = get_cloud_adapter(cloud_account.provider)
        plan = await adapter.preview_remediation(
            account_identifier=cloud_account.account_identifier,
            credentials={},
            action_type=action_type,
            resource_external_id=resource.external_id,
            resource_config=resource.configuration,
            parameters=parameters,
        )
        action = RemediationAction(
            organization_id=organization_id,
            finding_id=finding.id if finding else None,
            cloud_account_id=cloud_account.id,
            resource_id=resource.id,
            action_type=plan.action_type,
            title=plan.title,
            description=plan.description,
            impact_level=plan.impact_level,
            status="pending_approval",
            dry_run=dry_run,
            requires_approval=True,
            before_state=plan.before_state,
            proposed_after_state=plan.proposed_after_state,
            requested_by_id=requested_by.id,
        )
        db.add(action)
        await db.flush()
        return action

    async def approve(
        self,
        db: AsyncSession,
        *,
        action: RemediationAction,
        approver: User,
        decision: str,
        justification: str,
        is_emergency: bool = False,
    ) -> RemediationAction:
        if decision not in ("approved", "rejected"):
            raise ValueError("Decision must be 'approved' or 'rejected'")
        if action.status not in ("pending_approval", "approved"):
            raise RemediationPolicyError(f"Cannot approve remediation in state '{action.status}'")

        org_settings = (
            await db.execute(
                select(OrganizationSettings).where(
                    OrganizationSettings.organization_id == action.organization_id
                )
            )
        ).scalar_one_or_none()

        # Dual-control enforcement for emergency or high-impact actions
        if (
            decision == "approved"
            and (action.impact_level == "emergency" or is_emergency)
            and (org_settings is None or org_settings.dual_control_emergency_remediation)
            and action.requested_by_id == approver.id
        ):
            raise RemediationPolicyError(
                "Dual-control policy requires an independent approver for emergency remediations."
            )

        approval = RemediationApproval(
            organization_id=action.organization_id,
            remediation_id=action.id,
            approver_id=approver.id,
            approver_email=approver.email,
            decision=decision,
            justification=justification,
            is_emergency=is_emergency,
        )
        db.add(approval)
        action.status = "approved" if decision == "approved" else "rejected"
        await db.flush()
        return action

    async def execute(
        self,
        db: AsyncSession,
        *,
        action: RemediationAction,
        executor: User,
        dry_run: bool | None = None,
        parameters: dict[str, Any] | None = None,
    ) -> RemediationAction:
        if action.status != "approved":
            raise RemediationPolicyError(
                "Remediation must be explicitly approved before execution."
            )

        effective_dry_run = action.dry_run if dry_run is None else dry_run
        account = (
            await db.execute(
                select(CloudAccount).where(CloudAccount.id == action.cloud_account_id)
            )
        ).scalar_one()

        resource = None
        if action.resource_id:
            resource = (
                await db.execute(
                    select(CloudResource).where(CloudResource.id == action.resource_id)
                )
            ).scalar_one_or_none()
        if resource is None:
            raise RemediationPolicyError("Target cloud resource no longer exists.")

        org_settings = (
            await db.execute(
                select(OrganizationSettings).where(
                    OrganizationSettings.organization_id == action.organization_id
                )
            )
        ).scalar_one_or_none()

        # Dry-run executes safely without modifying cloud infrastructure
        if effective_dry_run:
            action.dry_run = True
            action.status = "dry_run_completed"
            action.executed_by_id = executor.id
            action.executed_at = utcnow()
            action.after_state = action.proposed_after_state
            action.provider_confirmation = {
                "dry_run": True,
                "confirmed_by_provider": False,
                "note": "Dry-run simulation completed; no cloud resources were modified.",
            }
            await db.flush()
            return action

        # Live mutation guardrails: require explicit org AND account write enablement
        if org_settings is not None and not org_settings.allow_write_remediation:
            raise RemediationPolicyError(
                "Organization settings are in read-only mode (allow_write_remediation=false)."
            )
        if account.access_mode == "read_only":
            raise RemediationPolicyError(
                "Cloud account is configured as read_only; authorize read_write access_mode before live remediation."
            )

        cred = (
            await db.execute(
                select(CloudCredential).where(
                    CloudCredential.cloud_account_id == account.id,
                    CloudCredential.is_active.is_(True),
                )
            )
        ).scalar_one_or_none()
        if cred is None:
            raise RemediationPolicyError("No active cloud credentials available for remediation.")

        creds_dict = EnvelopeCrypto().decrypt_json(
            cred.encrypted_payload, aad=str(account.organization_id)
        )
        adapter = get_cloud_adapter(account.provider)
        result = await adapter.execute_remediation(
            account_identifier=account.account_identifier,
            credentials=creds_dict,
            action_type=action.action_type,
            resource_external_id=resource.external_id,
            proposed_after_state=action.proposed_after_state,
            parameters=parameters,
        )

        action.dry_run = False
        action.executed_by_id = executor.id
        action.executed_at = utcnow()
        action.after_state = result.after_state
        action.provider_confirmation = result.provider_confirmation

        if result.success and result.confirmed_by_provider:
            action.status = "executed"
            action.error_message = None
            if action.finding_id:
                finding = (
                    await db.execute(
                        select(Finding).where(Finding.id == action.finding_id)
                    )
                ).scalar_one_or_none()
                if finding:
                    finding.status = "resolved"
                    finding.resolved_at = utcnow()
        else:
            action.status = "partial_failure" if result.partial_failure else "failed"
            action.error_message = result.message

        await db.flush()
        return action

    async def rollback(
        self,
        db: AsyncSession,
        *,
        action: RemediationAction,
        actor: User,
    ) -> RemediationAction:
        if action.status != "executed":
            raise RemediationPolicyError("Only live-executed remediations can be rolled back.")

        account = (
            await db.execute(
                select(CloudAccount).where(CloudAccount.id == action.cloud_account_id)
            )
        ).scalar_one()
        resource = (
            await db.execute(
                select(CloudResource).where(CloudResource.id == action.resource_id)
            )
        ).scalar_one()
        cred = (
            await db.execute(
                select(CloudCredential).where(
                    CloudCredential.cloud_account_id == account.id,
                    CloudCredential.is_active.is_(True),
                )
            )
        ).scalar_one_or_none()
        if cred is None:
            raise RemediationPolicyError("No active credentials for rollback.")

        creds_dict = EnvelopeCrypto().decrypt_json(
            cred.encrypted_payload, aad=str(account.organization_id)
        )
        adapter = get_cloud_adapter(account.provider)
        res = await adapter.rollback_remediation(
            account_identifier=account.account_identifier,
            credentials=creds_dict,
            action_type=action.action_type,
            resource_external_id=resource.external_id,
            before_state=action.before_state,
        )
        if res.success and res.confirmed_by_provider:
            action.status = "rolled_back"
            action.rolled_back_at = utcnow()
            action.after_state = res.after_state
        else:
            action.error_message = res.message
        await db.flush()
        return action
