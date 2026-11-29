"""Incremental cloud asset discovery, configuration diffing, and relationship graph persistence."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.cloud.base import DiscoveredAsset, DiscoveredRelationship
from app.db.base import utcnow
from app.db.models import CloudAccount, CloudResource, ResourceRelationship, ResourceSnapshot


@dataclass(slots=True)
class DiscoverySummary:
    discovered_count: int
    created_count: int
    updated_count: int
    unchanged_count: int
    deleted_count: int
    relationships_count: int
    resources: list[CloudResource]


def compute_config_hash(config: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hash over normalized resource configuration JSON."""
    serialized = json.dumps(config, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def compute_config_diff(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Produce a concise structured configuration diff between two asset snapshots."""
    added = {k: new[k] for k in new if k not in old}
    removed = {k: old[k] for k in old if k not in new}
    changed = {
        k: {"from": old[k], "to": new[k]}
        for k in new
        if k in old and old[k] != new[k]
    }
    return {"added": added, "removed": removed, "changed": changed}


class AssetDiscoveryEngine:
    """Synchronizes discovered multi-cloud resources incrementally into PostgreSQL."""

    async def sync_assets(
        self,
        db: AsyncSession,
        account: CloudAccount,
        discovered: list[DiscoveredAsset],
        relationships: list[DiscoveredRelationship],
        *,
        mark_missing_deleted: bool = True,
    ) -> DiscoverySummary:
        now = utcnow()
        existing_stmt = select(CloudResource).where(
            CloudResource.cloud_account_id == account.id
        )
        existing_rows = (await db.execute(existing_stmt)).scalars().all()
        by_ext_id: dict[str, CloudResource] = {r.external_id: r for r in existing_rows}

        created = 0
        updated = 0
        unchanged = 0
        seen_ext_ids: set[str] = set()
        active_resources: list[CloudResource] = []

        for item in discovered:
            seen_ext_ids.add(item.external_id)
            cfg_hash = compute_config_hash(item.configuration)
            existing = by_ext_id.get(item.external_id)

            if existing is None:
                res = CloudResource(
                    organization_id=account.organization_id,
                    cloud_account_id=account.id,
                    external_id=item.external_id,
                    name=item.name[:255],
                    provider=item.provider,
                    region=item.region[:64],
                    resource_type=item.resource_type[:80],
                    configuration=item.configuration,
                    config_hash=cfg_hash,
                    security_status="healthy",
                    risk_score=0.0,
                    is_public=item.is_public,
                    criticality=item.criticality,
                    ownership_metadata=item.ownership_metadata,
                    first_discovered_at=now,
                    last_observed_at=now,
                    is_deleted=False,
                )
                db.add(res)
                await db.flush()
                db.add(
                    ResourceSnapshot(
                        organization_id=account.organization_id,
                        resource_id=res.id,
                        config_hash=cfg_hash,
                        configuration=item.configuration,
                        diff_summary={"initial_discovery": True},
                        captured_at=now,
                    )
                )
                by_ext_id[item.external_id] = res
                active_resources.append(res)
                created += 1
            else:
                existing.last_observed_at = now
                existing.name = item.name[:255]
                existing.region = item.region[:64]
                existing.is_public = item.is_public
                existing.criticality = item.criticality
                existing.ownership_metadata = item.ownership_metadata
                existing.is_deleted = False

                if existing.config_hash != cfg_hash:
                    diff = compute_config_diff(existing.configuration, item.configuration)
                    existing.configuration = item.configuration
                    existing.config_hash = cfg_hash
                    db.add(
                        ResourceSnapshot(
                            organization_id=account.organization_id,
                            resource_id=existing.id,
                            config_hash=cfg_hash,
                            configuration=item.configuration,
                            diff_summary=diff,
                            captured_at=now,
                        )
                    )
                    updated += 1
                else:
                    unchanged += 1
                active_resources.append(existing)

        deleted = 0
        if mark_missing_deleted:
            for ext_id, existing in by_ext_id.items():
                if ext_id not in seen_ext_ids and not existing.is_deleted:
                    existing.is_deleted = True
                    deleted += 1

        await db.flush()

        # Infer additional identity/network/encryption relationships if not explicitly provided
        inferred = list(relationships)
        for item in discovered:
            cfg = item.configuration
            if item.resource_type == "vm" and cfg.get("iam_instance_profile"):
                inferred.append(
                    DiscoveredRelationship(
                        source_external_id=item.external_id,
                        target_external_id=str(cfg["iam_instance_profile"]),
                        relationship_type="USES_IDENTITY",
                    )
                )
            if item.resource_type == "storage_bucket" and cfg.get("kms_key_name"):
                inferred.append(
                    DiscoveredRelationship(
                        source_external_id=item.external_id,
                        target_external_id=str(cfg["kms_key_name"]),
                        relationship_type="ENCRYPTED_BY",
                    )
                )

        # Persist unique relationships between discovered assets
        existing_rels_stmt = select(ResourceRelationship).where(
            ResourceRelationship.organization_id == account.organization_id
        )
        existing_rel_keys = {
            (r.source_resource_id, r.target_resource_id, r.relationship_type)
            for r in (await db.execute(existing_rels_stmt)).scalars().all()
        }

        rel_count = 0
        for rel in inferred:
            src = by_ext_id.get(rel.source_external_id)
            dst = by_ext_id.get(rel.target_external_id)
            if src is None or dst is None or src.id == dst.id:
                continue
            key = (src.id, dst.id, rel.relationship_type)
            if key not in existing_rel_keys:
                db.add(
                    ResourceRelationship(
                        organization_id=account.organization_id,
                        source_resource_id=src.id,
                        target_resource_id=dst.id,
                        relationship_type=rel.relationship_type,
                        metadata_json=rel.metadata,
                    )
                )
                existing_rel_keys.add(key)
                rel_count += 1

        await db.flush()
        return DiscoverySummary(
            discovered_count=len(discovered),
            created_count=created,
            updated_count=updated,
            unchanged_count=unchanged,
            deleted_count=deleted,
            relationships_count=rel_count,
            resources=active_resources,
        )
