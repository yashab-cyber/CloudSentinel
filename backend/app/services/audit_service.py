"""Immutable hash-chained security audit trail service."""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import redact_mapping
from app.db.base import utcnow
from app.db.models import AuditLog


async def record_audit_event(
    db: AsyncSession,
    *,
    organization_id: uuid.UUID | None,
    actor_user_id: uuid.UUID | None,
    actor_email: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    status: str = "success",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append a tamper-evident hash-chained audit record."""
    prev_stmt = (
        select(AuditLog.entry_hash)
        .where(AuditLog.organization_id == organization_id)
        .order_by(desc(AuditLog.created_at))
        .limit(1)
    )
    prev_hash = (await db.execute(prev_stmt)).scalar_one_or_none() or ("0" * 64)
    now = utcnow()
    safe_details = redact_mapping(details or {})

    payload_str = json.dumps(
        {
            "prev_hash": prev_hash,
            "organization_id": str(organization_id) if organization_id else None,
            "actor_email": actor_email,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "status": status,
            "details": safe_details,
            "ts": now.isoformat(),
        },
        sort_keys=True,
        default=str,
    )
    entry_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()

    entry = AuditLog(
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        ip_address=ip_address,
        user_agent=(user_agent or "")[:500] or None,
        status=status,
        details_json=safe_details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=now,
    )
    db.add(entry)
    await db.flush()
    return entry
