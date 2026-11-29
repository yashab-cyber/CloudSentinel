"""Behavioural anomaly detection for cloud audit and access telemetry."""

from __future__ import annotations

import math
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.cloud.base import NormalizedCloudEvent
from app.db.models import CloudAccount, CloudEvent
from app.engines.threat_intel.engine import ThreatIntelEngine

PRIVILEGE_ESCALATION_ACTIONS = {
    "AttachUserPolicy",
    "AttachRolePolicy",
    "AttachGroupPolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "CreatePolicy",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "AssumeRole",
    "AssumeRoleWithSAML",
    "AssumeRoleWithWebIdentity",
    "CreateAccessKey",
    "UpdateAssumeRolePolicy",
    "SetIamPolicy",
    "Microsoft.Authorization/roleAssignments/write",
}

DESTRUCTIVE_OR_EVASIVE_ACTIONS = {
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "DeleteBucket",
    "DeleteDBInstance",
    "TerminateInstances",
    "DeleteSnapshot",
    "DisableKey",
    "ScheduleKeyDeletion",
    "DeleteFlowLogs",
}

RESOURCE_PROVISION_ACTIONS = {
    "RunInstances",
    "CreateFunction",
    "CreateCluster",
    "CreateUser",
    "CreateServiceAccount",
}

DATA_ACCESS_ACTIONS = {
    "GetObject",
    "SelectObjectContent",
    "DownloadBlob",
    "storage.objects.get",
    "CreateSnapshot",
    "CopySnapshot",
}

AUTH_ACTIONS = {
    "ConsoleLogin",
    "GetSessionToken",
    "Authenticate",
    "SignIn",
}


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))


class ThreatMonitoringEngine:
    """Evaluates normalized cloud events for behavioural anomalies and threat intel matches."""

    def __init__(self, threat_intel_engine: ThreatIntelEngine | None = None) -> None:
        self._ti = threat_intel_engine or ThreatIntelEngine()

    async def ingest_and_analyze_events(
        self,
        db: AsyncSession,
        account: CloudAccount,
        normalized_events: list[NormalizedCloudEvent],
    ) -> list[CloudEvent]:
        if not normalized_events:
            return []

        # Deduplicate against already stored event keys for this cloud account
        dedup_keys = [e.event_dedup_key for e in normalized_events]
        existing_keys = set(
            (
                await db.execute(
                    select(CloudEvent.event_dedup_key).where(
                        CloudEvent.cloud_account_id == account.id,
                        CloudEvent.event_dedup_key.in_(dedup_keys),
                    )
                )
            ).scalars().all()
        )

        new_items = [e for e in normalized_events if e.event_dedup_key not in existing_keys]
        if not new_items:
            return []

        # Load 14-day actor history for baseline behavioral comparisons
        since_baseline = datetime.now(timezone.utc) - timedelta(days=14)
        hist_events = (
            await db.execute(
                select(CloudEvent)
                .where(
                    CloudEvent.organization_id == account.organization_id,
                    CloudEvent.event_time >= since_baseline,
                )
                .order_by(CloudEvent.event_time.asc())
            )
        ).scalars().all()

        actor_countries: dict[str, set[str]] = defaultdict(set)
        actor_hours: dict[str, list[int]] = defaultdict(list)
        actor_last_geo: dict[str, tuple[datetime, float, float, str]] = {}
        actor_hourly_counts: dict[str, int] = defaultdict(int)
        actor_failed_logins: dict[str, int] = defaultdict(int)
        actor_data_reads: dict[str, int] = defaultdict(int)
        actor_provision_counts: dict[str, int] = defaultdict(int)

        recent_1h = datetime.now(timezone.utc) - timedelta(hours=1)
        for he in hist_events:
            if he.geo_country:
                actor_countries[he.actor_id].add(he.geo_country)
            actor_hours[he.actor_id].append(he.event_time.hour)
            if he.geo_lat is not None and he.geo_lon is not None:
                actor_last_geo[he.actor_id] = (
                    he.event_time,
                    he.geo_lat,
                    he.geo_lon,
                    he.geo_country or "",
                )
            if he.event_time >= recent_1h:
                actor_hourly_counts[he.actor_id] += 1
                if he.action in AUTH_ACTIONS and he.status == "failed":
                    actor_failed_logins[he.actor_id] += 1
                if he.action in DATA_ACCESS_ACTIONS:
                    actor_data_reads[he.actor_id] += 1
                if he.action in RESOURCE_PROVISION_ACTIONS:
                    actor_provision_counts[he.actor_id] += 1

        active_iocs = await self._ti.load_active_indicators(db, account.organization_id)
        persisted: list[CloudEvent] = []

        # Process chronologically so intra-batch correlations update baselines accurately
        for item in sorted(new_items, key=lambda x: x.event_time):
            ev_time = (
                item.event_time.replace(tzinfo=timezone.utc)
                if item.event_time.tzinfo is None
                else item.event_time
            )
            reasons: list[str] = []
            score = 0.0

            actor = item.actor_id
            actor_hourly_counts[actor] += 1

            # 1. Threat Intelligence IOC matching
            ev_dict = {
                "source_ip": item.source_ip,
                "user_agent": item.user_agent,
                "raw_metadata": item.raw_metadata,
            }
            ti_matches = self._ti.match_event(ev_dict, active_iocs)
            if ti_matches:
                top_conf = max(m["confidence"] for m in ti_matches)
                score += 45.0 * top_conf
                sources = ", ".join(sorted({m["source_name"] for m in ti_matches}))
                reasons.append(f"Matched active threat intelligence indicator (sources: {sources})")

            # 2. Failed login burst / unusual auth
            if item.action in AUTH_ACTIONS and item.status == "failed":
                actor_failed_logins[actor] += 1
                if actor_failed_logins[actor] >= 5:
                    score += 28.0
                    reasons.append(
                        f"Repeated authentication failures ({actor_failed_logins[actor]} in 1h) for {actor}"
                    )

            # 3. Geographic context anomaly (NEVER marks IP malicious solely by geo)
            if item.geo_country:
                known = actor_countries[actor]
                if known and item.geo_country not in known:
                    score += 18.0
                    reasons.append(
                        f"Unusual geographic access context: country '{item.geo_country}' not in baseline {sorted(known)}"
                    )
                actor_countries[actor].add(item.geo_country)

            if item.geo_lat is not None and item.geo_lon is not None:
                prev_geo = actor_last_geo.get(actor)
                if prev_geo is not None:
                    prev_time, plat, plon, pcountry = prev_geo
                    dt_hours = abs((ev_time - prev_time).total_seconds()) / 3600.0
                    dist_km = _haversine_km(plat, plon, item.geo_lat, item.geo_lon)
                    if dt_hours > 0 and dist_km > 500 and (dist_km / max(dt_hours, 0.05)) > 900:
                        score += 32.0
                        reasons.append(
                            f"Impossible travel velocity detected ({round(dist_km)} km in {round(dt_hours, 2)}h from {pcountry} to {item.geo_country or 'unknown'})"
                        )
                actor_last_geo[actor] = (ev_time, item.geo_lat, item.geo_lon, item.geo_country or "")

            # 4. Abnormal API request frequency
            if actor_hourly_counts[actor] >= 50:
                score += 22.0
                reasons.append(f"Abnormal API request burst ({actor_hourly_counts[actor]} calls/hour) for {actor}")

            # 5. Unexpected privilege changes
            if item.action in PRIVILEGE_ESCALATION_ACTIONS:
                score += 26.0
                reasons.append(f"Sensitive privilege or role assumption operation: {item.action}")

            # 6. Defense evasion / destructive changes
            if item.action in DESTRUCTIVE_OR_EVASIVE_ACTIONS:
                score += 38.0
                reasons.append(f"Destructive or logging-evasion action observed: {item.action}")

            # 7. Unusual resource provisioning burst
            if item.action in RESOURCE_PROVISION_ACTIONS:
                actor_provision_counts[actor] += 1
                if actor_provision_counts[actor] >= 5:
                    score += 25.0
                    reasons.append(f"Unusual resource creation burst ({actor_provision_counts[actor]} provisions) by {actor}")

            # 8. Abnormal data access / exfiltration volume
            if item.action in DATA_ACCESS_ACTIONS:
                actor_data_reads[actor] += 1
                if actor_data_reads[actor] >= 15 or item.bytes_transferred >= 500_000_000:
                    score += 30.0
                    reasons.append(
                        f"Abnormal data access pattern (reads={actor_data_reads[actor]}, bytes={item.bytes_transferred})"
                    )

            # 9. Outside established activity hours
            hist_hrs = actor_hours[actor]
            if len(hist_hrs) >= 10:
                min_dist = min(
                    min(abs(ev_time.hour - h), 24 - abs(ev_time.hour - h))
                    for h in hist_hrs
                )
                if min_dist >= 5:
                    score += 12.0
                    reasons.append(f"Activity at {ev_time.hour:02d}:00 UTC outside historical pattern for {actor}")
            actor_hours[actor].append(ev_time.hour)

            capped_score = round(min(100.0, score), 2)
            is_anomalous = capped_score >= 25.0

            row = CloudEvent(
                organization_id=account.organization_id,
                cloud_account_id=account.id,
                event_dedup_key=item.event_dedup_key,
                provider=item.provider,
                region=item.region,
                event_time=ev_time,
                event_type=item.event_type,
                action=item.action,
                actor_id=actor,
                actor_type=item.actor_type,
                resource_external_id=item.resource_external_id,
                resource_type=item.resource_type,
                source_ip=item.source_ip,
                user_agent=item.user_agent,
                geo_country=item.geo_country,
                geo_city=item.geo_city,
                geo_lat=item.geo_lat,
                geo_lon=item.geo_lon,
                asn=item.asn,
                status=item.status,
                bytes_transferred=item.bytes_transferred,
                is_anomalous=is_anomalous,
                anomaly_score=capped_score,
                anomaly_reasons=reasons,
                threat_intel_matches=ti_matches,
                raw_metadata=item.raw_metadata,
            )
            db.add(row)
            persisted.append(row)

        await db.flush()
        return persisted
