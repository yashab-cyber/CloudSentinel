"""Cloud asset inventory, filtering, relationship topology, and configuration history routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import asc, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_permission
from app.db.models import CloudResource, Finding, ResourceRelationship, ResourceSnapshot
from app.db.session import get_db_session
from app.schemas.models import CloudResourceResponse

router = APIRouter(prefix="/assets", tags=["Assets"])


@router.get("")
async def list_assets(
    provider: str | None = Query(default=None),
    resource_type: str | None = Query(default=None),
    region: str | None = Query(default=None),
    security_status: str | None = Query(default=None),
    is_public: bool | None = Query(default=None),
    search: str | None = Query(default=None),
    sort_by: str = Query(default="risk_score"),
    sort_order: str = Query(default="desc"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require_permission("assets:read")),
    db: AsyncSession = Depends(get_db_session),
):
    stmt = select(CloudResource).where(
        CloudResource.organization_id == ctx.organization_id,
        CloudResource.is_deleted.is_(False),
    )
    if provider:
        stmt = stmt.where(CloudResource.provider == provider)
    if resource_type:
        stmt = stmt.where(CloudResource.resource_type == resource_type)
    if region:
        stmt = stmt.where(CloudResource.region == region)
    if security_status:
        stmt = stmt.where(CloudResource.security_status == security_status)
    if is_public is not None:
        stmt = stmt.where(CloudResource.is_public == is_public)
    if search:
        stmt = stmt.where(
            or_(
                CloudResource.name.ilike(f"%{search}%"),
                CloudResource.external_id.ilike(f"%{search}%"),
                CloudResource.resource_type.ilike(f"%{search}%"),
            )
        )

    total = (
        await db.execute(select(func.count()).select_from(stmt.subquery()))
    ).scalar_one()

    sort_col = {
        "risk_score": CloudResource.risk_score,
        "name": CloudResource.name,
        "last_observed_at": CloudResource.last_observed_at,
    }.get(sort_by, CloudResource.risk_score)
    order_fn = asc if sort_order == "asc" else desc

    items = (
        await db.execute(stmt.order_by(order_fn(sort_col)).limit(limit).offset(offset))
    ).scalars().all()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [CloudResourceResponse.model_validate(i) for i in items],
    }


@router.get("/{asset_id}")
async def get_asset_detail(
    asset_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permission("assets:read")),
    db: AsyncSession = Depends(get_db_session),
):
    asset = (
        await db.execute(
            select(CloudResource).where(
                CloudResource.id == asset_id,
                CloudResource.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")

    findings = (
        await db.execute(
            select(Finding).where(
                Finding.resource_id == asset.id,
                Finding.organization_id == ctx.organization_id,
            )
        )
    ).scalars().all()

    rels = (
        await db.execute(
            select(ResourceRelationship).where(
                ResourceRelationship.organization_id == ctx.organization_id,
                or_(
                    ResourceRelationship.source_resource_id == asset.id,
                    ResourceRelationship.target_resource_id == asset.id,
                ),
            )
        )
    ).scalars().all()

    return {
        "asset": CloudResourceResponse.model_validate(asset),
        "findings": [
            {
                "id": str(f.id),
                "rule_code": f.rule_code,
                "title": f.title,
                "severity": f.severity,
                "status": f.status,
                "risk_score": f.risk_score,
            }
            for f in findings
        ],
        "relationships": [
            {
                "id": str(r.id),
                "source_resource_id": str(r.source_resource_id),
                "target_resource_id": str(r.target_resource_id),
                "relationship_type": r.relationship_type,
                "metadata": r.metadata_json,
            }
            for r in rels
        ],
    }


@router.get("/{asset_id}/history")
async def get_asset_history(
    asset_id: uuid.UUID,
    ctx: AuthContext = Depends(require_permission("assets:read")),
    db: AsyncSession = Depends(get_db_session),
):
    asset = (
        await db.execute(
            select(CloudResource).where(
                CloudResource.id == asset_id,
                CloudResource.organization_id == ctx.organization_id,
            )
        )
    ).scalar_one_or_none()
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")

    snapshots = (
        await db.execute(
            select(ResourceSnapshot)
            .where(
                ResourceSnapshot.resource_id == asset.id,
                ResourceSnapshot.organization_id == ctx.organization_id,
            )
            .order_by(desc(ResourceSnapshot.captured_at))
            .limit(50)
        )
    ).scalars().all()

    return [
        {
            "id": str(s.id),
            "config_hash": s.config_hash,
            "diff_summary": s.diff_summary,
            "configuration": s.configuration,
            "captured_at": s.captured_at,
        }
        for s in snapshots
    ]
