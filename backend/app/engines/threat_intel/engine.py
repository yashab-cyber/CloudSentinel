"""Threat intelligence engine with feed ingestion, CIDR/domain/credential IOC matching, and FP controls."""

from __future__ import annotations

import csv
import io
import ipaddress
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import EnvelopeCrypto
from app.core.ssrf import safe_http_request
from app.db.base import utcnow
from app.db.models import CloudEvent, ThreatFeed, ThreatIndicator


class ThreatIntelEngine:
    """Matches cloud telemetry against non-expired, non-suppressed threat indicators."""

    async def load_active_indicators(
        self, db: AsyncSession, organization_id: uuid.UUID
    ) -> list[ThreatIndicator]:
        now = utcnow()
        stmt = select(ThreatIndicator).where(
            ThreatIndicator.organization_id == organization_id,
            ThreatIndicator.is_false_positive.is_(False),
            or_(
                ThreatIndicator.expires_at.is_(None),
                ThreatIndicator.expires_at > now,
            ),
        )
        return list((await db.execute(stmt)).scalars().all())

    @staticmethod
    def match_event(
        event: CloudEvent | dict[str, Any], indicators: list[ThreatIndicator]
    ) -> list[dict[str, Any]]:
        """Evaluate an event against active IOCs preserving full source attribution.

        Note: Never flags an IP as malicious solely because of its geographic location.
        """
        source_ip = event.source_ip if isinstance(event, CloudEvent) else event.get("source_ip")
        user_agent = event.user_agent if isinstance(event, CloudEvent) else event.get("user_agent")
        raw_meta = event.raw_metadata if isinstance(event, CloudEvent) else event.get("raw_metadata", {})
        domain = str(raw_meta.get("domain", "")).lower().strip()
        cred_prefix = str(raw_meta.get("credential_hash_prefix", "")).lower().strip()

        ip_obj = None
        if source_ip:
            try:
                ip_obj = ipaddress.ip_address(source_ip)
            except ValueError:
                ip_obj = None

        matches: list[dict[str, Any]] = []
        for ind in indicators:
            if ind.is_false_positive:
                continue
            if ind.expires_at and ind.expires_at <= utcnow():
                continue

            itype = ind.indicator_type.lower()
            ival = ind.indicator_value.strip()
            matched = False

            if itype == "ip" and source_ip and source_ip == ival:
                matched = True
            elif itype == "cidr" and ip_obj is not None:
                try:
                    net = ipaddress.ip_network(ival, strict=False)
                    matched = ip_obj in net
                except ValueError:
                    matched = False
            elif itype == "domain" and domain:
                matched = domain == ival.lower() or domain.endswith(f".{ival.lower()}")
            elif itype == "credential_hash_prefix" and cred_prefix:
                matched = cred_prefix.startswith(ival.lower())
            elif itype == "user_agent" and user_agent:
                matched = ival.lower() in user_agent.lower()

            if matched:
                matches.append(
                    {
                        "indicator_id": str(ind.id),
                        "indicator_type": ind.indicator_type,
                        "indicator_value": ind.indicator_value,
                        "source_name": ind.source_name,
                        "feed_id": str(ind.feed_id) if ind.feed_id else None,
                        "confidence": ind.confidence,
                        "severity": ind.severity,
                        "tags": ind.tags,
                    }
                )
        return matches

    async def sync_feed(
        self,
        db: AsyncSession,
        feed: ThreatFeed,
        crypto: EnvelopeCrypto | None = None,
    ) -> int:
        """Fetch external threat feed via SSRF-hardened HTTP client and upsert IOCs."""
        if not feed.source_url or feed.feed_type == "manual":
            feed.last_synced_at = utcnow()
            feed.last_status = "manual_no_sync"
            return 0

        headers: dict[str, str] = {"Accept": "application/json, text/csv, text/plain"}
        if feed.auth_header_encrypted:
            enc = crypto or EnvelopeCrypto()
            auth_data = enc.decrypt_json(feed.auth_header_encrypted, aad=str(feed.organization_id))
            if auth_data.get("header_name") and auth_data.get("header_value"):
                headers[auth_data["header_name"]] = auth_data["header_value"]

        try:
            resp = await safe_http_request(
                "GET",
                feed.source_url,
                headers=headers,
                timeout=15.0,
                allow_http=True,
            )
            resp.raise_for_status()
            parsed = self._parse_feed_payload(feed.feed_type, resp.text, feed.name)
        except Exception as exc:
            feed.last_synced_at = utcnow()
            feed.last_status = "error"
            feed.last_error = str(exc)
            await db.flush()
            raise

        upserted = 0
        existing_stmt = select(ThreatIndicator).where(
            ThreatIndicator.organization_id == feed.organization_id
        )
        existing_map = {
            (i.indicator_type, i.indicator_value): i
            for i in (await db.execute(existing_stmt)).scalars().all()
        }

        default_expiry = utcnow() + timedelta(days=30)
        for item in parsed:
            key = (item["indicator_type"], item["indicator_value"])
            if key in existing_map:
                ind = existing_map[key]
                ind.confidence = item.get("confidence", ind.confidence)
                ind.severity = item.get("severity", ind.severity)
                ind.expires_at = item.get("expires_at") or default_expiry
                ind.feed_id = feed.id
            else:
                ind = ThreatIndicator(
                    organization_id=feed.organization_id,
                    feed_id=feed.id,
                    indicator_type=item["indicator_type"],
                    indicator_value=item["indicator_value"],
                    source_name=feed.name,
                    confidence=item.get("confidence", 0.8),
                    severity=item.get("severity", "high"),
                    description=item.get("description"),
                    tags=item.get("tags", []),
                    expires_at=item.get("expires_at") or default_expiry,
                )
                db.add(ind)
                existing_map[key] = ind
            upserted += 1

        feed.last_synced_at = utcnow()
        feed.last_status = "synced"
        feed.last_error = None
        feed.indicator_count = upserted
        await db.flush()
        return upserted

    @staticmethod
    def _parse_feed_payload(
        feed_type: str, body: str, source_name: str
    ) -> list[dict[str, Any]]:
        import json

        items: list[dict[str, Any]] = []
        if feed_type == "csv":
            reader = csv.DictReader(io.StringIO(body))
            for row in reader:
                val = (row.get("value") or row.get("indicator") or row.get("ip") or "").strip()
                itype = (row.get("type") or row.get("indicator_type") or "ip").strip().lower()
                if val:
                    items.append(
                        {
                            "indicator_type": itype,
                            "indicator_value": val,
                            "confidence": float(row.get("confidence") or 0.8),
                            "severity": (row.get("severity") or "high").lower(),
                            "description": row.get("description"),
                        }
                    )
            return items

        data = json.loads(body)
        if isinstance(data, dict):
            raw_list = data.get("objects") or data.get("indicators") or data.get("data") or []
        elif isinstance(data, list):
            raw_list = data
        else:
            raw_list = []

        for entry in raw_list:
            if not isinstance(entry, dict):
                continue
            # STIX 2.1 indicator pattern support
            pattern = entry.get("pattern", "")
            if entry.get("type") == "indicator" and pattern:
                if "ipv4-addr:value" in pattern and "'" in pattern:
                    val = pattern.split("'")[1]
                    items.append(
                        {
                            "indicator_type": "ip",
                            "indicator_value": val,
                            "confidence": float(entry.get("confidence", 80)) / 100.0,
                            "severity": "high",
                            "description": entry.get("name") or entry.get("description"),
                            "tags": entry.get("labels", []),
                        }
                    )
                    continue

            val = str(entry.get("value") or entry.get("indicator_value") or entry.get("ip") or "").strip()
            itype = str(entry.get("indicator_type") or entry.get("type") or "ip").lower()
            if val:
                items.append(
                    {
                        "indicator_type": itype,
                        "indicator_value": val,
                        "confidence": float(entry.get("confidence", 0.8)),
                        "severity": str(entry.get("severity", "high")).lower(),
                        "description": entry.get("description") or f"Feed {source_name}",
                        "tags": entry.get("tags", []),
                    }
                )
        return items
