"""Correlates cloud events, anomalies, threat intel, and misconfigurations into unified Incidents."""

from __future__ import annotations

import hashlib
import uuid
from collections import defaultdict
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import utcnow
from app.db.models import (
    CloudEvent,
    Finding,
    Incident,
    IncidentFinding,
    IncidentTimeline,
)
from app.engines.threat.engine import (
    AUTH_ACTIONS,
    DATA_ACCESS_ACTIONS,
    DESTRUCTIVE_OR_EVASIVE_ACTIONS,
    PRIVILEGE_ESCALATION_ACTIONS,
)


class EventCorrelationEngine:
    """Detects multi-step cloud attack chains and correlates them into deduplicated incidents."""

    async def correlate_organization(
        self,
        db: AsyncSession,
        organization_id: uuid.UUID,
        *,
        lookback_hours: int = 24,
    ) -> list[Incident]:
        since = utcnow() - timedelta(hours=lookback_hours)
        events = (
            await db.execute(
                select(CloudEvent)
                .where(
                    CloudEvent.organization_id == organization_id,
                    CloudEvent.event_time >= since,
                )
                .order_by(CloudEvent.event_time.asc())
            )
        ).scalars().all()

        if not events:
            return []

        open_findings = (
            await db.execute(
                select(Finding).where(
                    Finding.organization_id == organization_id,
                    Finding.status == "open",
                )
            )
        ).scalars().all()

        by_actor: dict[str, list[CloudEvent]] = defaultdict(list)
        for ev in events:
            by_actor[ev.actor_id].append(ev)

        created_or_updated: list[Incident] = []
        for actor, actor_events in by_actor.items():
            actions = {e.action for e in actor_events}
            anomalies = [e for e in actor_events if e.is_anomalous]
            ti_hits = [e for e in actor_events if e.threat_intel_matches]

            has_auth = bool(actions & AUTH_ACTIONS)
            has_priv_esc = bool(actions & PRIVILEGE_ESCALATION_ACTIONS)
            has_data_access = bool(actions & DATA_ACCESS_ACTIONS)
            has_evasion = bool(actions & DESTRUCTIVE_OR_EVASIVE_ACTIONS)

            chain_stages = sum([has_auth, has_priv_esc, has_data_access, has_evasion])
            high_anomaly = any(e.anomaly_score >= 60.0 for e in anomalies)

            # Trigger correlation when multi-stage attack pattern or high-confidence threat appears
            if not (
                (chain_stages >= 2 and (len(anomalies) >= 1 or has_priv_esc))
                or len(ti_hits) >= 1
                or high_anomaly
                or has_evasion
            ):
                continue

            day_bucket = actor_events[-1].event_time.strftime("%Y-%m-%d")
            corr_key = hashlib.sha256(
                f"{organization_id}:actor:{actor}:{day_bucket}".encode("utf-8")
            ).hexdigest()

            existing = (
                await db.execute(
                    select(Incident).where(
                        Incident.organization_id == organization_id,
                        Incident.correlation_key == corr_key,
                    )
                )
            ).scalar_one_or_none()

            max_anom = max((e.anomaly_score for e in actor_events), default=0.0)
            if ti_hits or (has_priv_esc and has_data_access) or has_evasion:
                severity = "critical"
                confidence = min(0.95, 0.72 + 0.06 * chain_stages)
            elif max_anom >= 50.0 or chain_stages >= 2:
                severity = "high"
                confidence = 0.78
            else:
                severity = "medium"
                confidence = 0.65

            affected_ext_ids = sorted(
                {e.resource_external_id for e in actor_events if e.resource_external_id}
            )
            source_ips = sorted({e.source_ip for e in actor_events if e.source_ip})
            stage_labels = []
            if has_auth:
                stage_labels.append("Authentication")
            if has_priv_esc:
                stage_labels.append("Privilege Escalation")
            if has_data_access:
                stage_labels.append("Sensitive Data Access")
            if has_evasion:
                stage_labels.append("Defense Evasion / Destruction")
            if ti_hits:
                stage_labels.append("Threat Intel IOC Match")

            title = f"Correlated {', '.join(stage_labels[:3]) or 'Suspicious Activity'} by {actor}"
            desc = (
                f"Correlated {len(actor_events)} cloud events ({len(anomalies)} anomalous) "
                f"for identity '{actor}' from IP(s) {', '.join(source_ips) or 'unknown'}. "
                f"Observed stages: {', '.join(stage_labels) or 'Behavioural anomaly'}."
            )
            recommended = [
                f"Audit recent permissions and active sessions for identity '{actor}'.",
                "Verify source IP addresses against authorized corporate egress ranges.",
            ]
            if has_priv_esc:
                recommended.append("Review newly attached IAM policies, roles, or access keys and revoke unauthorized grants.")
            if has_data_access:
                recommended.append("Inspect storage bucket access logs for unauthorized data exfiltration.")
            if has_evasion:
                recommended.append("Verify CloudTrail/Cloud Audit logging integrity and re-enable disabled trails immediately.")

            if existing is None:
                incident = Incident(
                    organization_id=organization_id,
                    correlation_key=corr_key,
                    title=title[:300],
                    description=desc,
                    severity=severity,
                    confidence=round(confidence, 2),
                    status="new",
                    first_detected_at=actor_events[0].event_time,
                    last_observed_at=actor_events[-1].event_time,
                    affected_asset_ids=affected_ext_ids,
                    associated_identities=[actor],
                    evidence_summary={
                        "event_count": len(actor_events),
                        "anomalous_event_count": len(anomalies),
                        "source_ips": source_ips,
                        "stages": stage_labels,
                        "threat_intel_hits": sum(len(e.threat_intel_matches) for e in ti_hits),
                    },
                    recommended_actions=recommended,
                )
                db.add(incident)
                await db.flush()
            else:
                incident = existing
                incident.last_observed_at = max(
                    incident.last_observed_at, actor_events[-1].event_time
                )
                incident.affected_asset_ids = sorted(
                    set(incident.affected_asset_ids) | set(affected_ext_ids)
                )
                incident.severity = (
                    "critical"
                    if "critical" in (incident.severity, severity)
                    else severity
                )
                incident.evidence_summary = {
                    "event_count": len(actor_events),
                    "anomalous_event_count": len(anomalies),
                    "source_ips": source_ips,
                    "stages": stage_labels,
                    "threat_intel_hits": sum(len(e.threat_intel_matches) for e in ti_hits),
                }

            # Append deduplicated timeline entries for anomalous or key chain events
            existing_ev_ids = set(
                (
                    await db.execute(
                        select(IncidentTimeline.source_event_id).where(
                            IncidentTimeline.incident_id == incident.id,
                            IncidentTimeline.source_event_id.is_not(None),
                        )
                    )
                ).scalars().all()
            )
            for ev in actor_events:
                if ev.id in existing_ev_ids:
                    continue
                if ev.is_anomalous or ev.action in (
                    PRIVILEGE_ESCALATION_ACTIONS | DATA_ACCESS_ACTIONS | DESTRUCTIVE_OR_EVASIVE_ACTIONS | AUTH_ACTIONS
                ):
                    db.add(
                        IncidentTimeline(
                            organization_id=organization_id,
                            incident_id=incident.id,
                            event_time=ev.event_time,
                            entry_type="event",
                            title=f"{ev.action} ({ev.status})",
                            description="; ".join(ev.anomaly_reasons)
                            if ev.anomaly_reasons
                            else f"Cloud action {ev.action} on {ev.resource_external_id or 'account'}",
                            actor=ev.actor_id,
                            source_event_id=ev.id,
                            evidence_json={
                                "source_ip": ev.source_ip,
                                "region": ev.region,
                                "anomaly_score": ev.anomaly_score,
                                "threat_intel_matches": ev.threat_intel_matches,
                            },
                        )
                    )

            # Link related open findings involving the same actor or affected resources
            existing_links = set(
                (
                    await db.execute(
                        select(IncidentFinding.finding_id).where(
                            IncidentFinding.incident_id == incident.id
                        )
                    )
                ).scalars().all()
            )
            for f in open_findings:
                if f.id in existing_links:
                    continue
                if any(ext in (f.title + " " + f.description) for ext in affected_ext_ids) or (
                    actor in f.title
                ):
                    db.add(IncidentFinding(incident_id=incident.id, finding_id=f.id))

            created_or_updated.append(incident)

        await db.flush()
        return created_or_updated
