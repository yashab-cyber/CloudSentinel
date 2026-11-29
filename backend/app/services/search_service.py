"""Unified security investigation search across assets, findings, incidents, and events."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import desc, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import CloudEvent, CloudResource, Finding, Incident


class UnifiedSearchService:
    """Queries resources, findings, incidents, and events using PostgreSQL FTS or ILIKE fallback."""

    async def search(
        self,
        db: AsyncSession,
        *,
        organization_id: uuid.UUID,
        query: str | None = None,
        provider: str | None = None,
        region: str | None = None,
        severity: str | None = None,
        actor: str | None = None,
        source_ip: str | None = None,
        event_type: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 25,
    ) -> dict[str, Any]:
        is_pg = bool(db.bind and db.bind.dialect.name == "postgresql")
        q_clean = (query or "").strip()

        # 1. Resources
        res_stmt = select(CloudResource).where(
            CloudResource.organization_id == organization_id,
            CloudResource.is_deleted.is_(False),
        )
        if provider:
            res_stmt = res_stmt.where(CloudResource.provider == provider)
        if region:
            res_stmt = res_stmt.where(CloudResource.region == region)
        if q_clean:
            if is_pg:
                res_stmt = res_stmt.where(
                    or_(
                        text("search_vector @@ plainto_tsquery('english', :q)").bindparams(q=q_clean),
                        CloudResource.external_id.ilike(f"%{q_clean}%"),
                        CloudResource.name.ilike(f"%{q_clean}%"),
                    )
                )
            else:
                res_stmt = res_stmt.where(
                    or_(
                        CloudResource.external_id.ilike(f"%{q_clean}%"),
                        CloudResource.name.ilike(f"%{q_clean}%"),
                        CloudResource.resource_type.ilike(f"%{q_clean}%"),
                    )
                )
        resources = (
            await db.execute(res_stmt.order_by(desc(CloudResource.risk_score)).limit(limit))
        ).scalars().all()

        # 2. Findings
        f_stmt = select(Finding).where(Finding.organization_id == organization_id)
        if provider:
            f_stmt = f_stmt.where(Finding.provider == provider)
        if region:
            f_stmt = f_stmt.where(Finding.region == region)
        if severity:
            f_stmt = f_stmt.where(Finding.severity == severity)
        if q_clean:
            if is_pg:
                f_stmt = f_stmt.where(
                    or_(
                        text("search_vector @@ plainto_tsquery('english', :q)").bindparams(q=q_clean),
                        Finding.rule_code.ilike(f"%{q_clean}%"),
                        Finding.title.ilike(f"%{q_clean}%"),
                    )
                )
            else:
                f_stmt = f_stmt.where(
                    or_(
                        Finding.rule_code.ilike(f"%{q_clean}%"),
                        Finding.title.ilike(f"%{q_clean}%"),
                        Finding.description.ilike(f"%{q_clean}%"),
                    )
                )
        findings = (
            await db.execute(f_stmt.order_by(desc(Finding.risk_score)).limit(limit))
        ).scalars().all()

        # 3. Incidents
        inc_stmt = select(Incident).where(Incident.organization_id == organization_id)
        if severity:
            inc_stmt = inc_stmt.where(Incident.severity == severity)
        if q_clean:
            if is_pg:
                inc_stmt = inc_stmt.where(
                    or_(
                        text("search_vector @@ plainto_tsquery('english', :q)").bindparams(q=q_clean),
                        Incident.title.ilike(f"%{q_clean}%"),
                    )
                )
            else:
                inc_stmt = inc_stmt.where(
                    or_(
                        Incident.title.ilike(f"%{q_clean}%"),
                        Incident.description.ilike(f"%{q_clean}%"),
                    )
                )
        incidents = (
            await db.execute(inc_stmt.order_by(desc(Incident.last_observed_at)).limit(limit))
        ).scalars().all()

        # 4. Cloud Events
        ev_stmt = select(CloudEvent).where(CloudEvent.organization_id == organization_id)
        if provider:
            ev_stmt = ev_stmt.where(CloudEvent.provider == provider)
        if region:
            ev_stmt = ev_stmt.where(CloudEvent.region == region)
        if actor:
            ev_stmt = ev_stmt.where(CloudEvent.actor_id.ilike(f"%{actor}%"))
        if source_ip:
            ev_stmt = ev_stmt.where(CloudEvent.source_ip == source_ip)
        if event_type:
            ev_stmt = ev_stmt.where(CloudEvent.event_type == event_type)
        if start_time:
            ev_stmt = ev_stmt.where(CloudEvent.event_time >= start_time)
        if end_time:
            ev_stmt = ev_stmt.where(CloudEvent.event_time <= end_time)
        if q_clean:
            if is_pg:
                ev_stmt = ev_stmt.where(
                    or_(
                        text("search_vector @@ plainto_tsquery('english', :q)").bindparams(q=q_clean),
                        CloudEvent.source_ip.ilike(f"%{q_clean}%"),
                        CloudEvent.actor_id.ilike(f"%{q_clean}%"),
                        CloudEvent.action.ilike(f"%{q_clean}%"),
                    )
                )
            else:
                ev_stmt = ev_stmt.where(
                    or_(
                        CloudEvent.action.ilike(f"%{q_clean}%"),
                        CloudEvent.actor_id.ilike(f"%{q_clean}%"),
                        CloudEvent.source_ip.ilike(f"%{q_clean}%"),
                        CloudEvent.resource_external_id.ilike(f"%{q_clean}%"),
                    )
                )
        events = (
            await db.execute(ev_stmt.order_by(desc(CloudEvent.event_time)).limit(limit))
        ).scalars().all()

        return {
            "resources": resources,
            "findings": findings,
            "incidents": incidents,
            "events": events,
        }
