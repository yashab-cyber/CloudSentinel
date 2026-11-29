"""Notification dispatcher with severity/provider routing, suppression deduplication, and retries."""

from __future__ import annotations

import asyncio
import json
import smtplib
import time
import uuid
from datetime import timedelta
from email.message import EmailMessage
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.security import EnvelopeCrypto, sign_webhook_payload
from app.core.ssrf import safe_http_request
from app.db.base import utcnow
from app.db.models import NotificationChannel, NotificationDelivery

_SEVERITY_RANK = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


class NotificationDispatcher:
    """Dispatches security notifications across Email, Slack, Teams, and HMAC Webhooks."""

    async def dispatch_event(
        self,
        db: AsyncSession,
        *,
        organization_id: uuid.UUID,
        event_type: str,
        severity: str,
        provider: str,
        dedup_scope: str,
        subject: str,
        payload: dict[str, Any],
    ) -> list[NotificationDelivery]:
        channels = (
            await db.execute(
                select(NotificationChannel).where(
                    NotificationChannel.organization_id == organization_id,
                    NotificationChannel.enabled.is_(True),
                )
            )
        ).scalars().all()

        crypto = EnvelopeCrypto()
        deliveries: list[NotificationDelivery] = []
        now = utcnow()
        sev_rank = _SEVERITY_RANK.get(severity.lower(), 0)

        for ch in channels:
            if sev_rank < _SEVERITY_RANK.get(ch.min_severity.lower(), 3):
                continue
            if ch.event_types and event_type not in ch.event_types:
                continue
            if ch.providers and provider not in ch.providers:
                continue

            # Suppression window deduplication bucket
            bucket_mins = max(1, ch.suppression_minutes or 30)
            window_idx = int(now.timestamp() // (bucket_mins * 60))
            dedup_key = f"{event_type}:{dedup_scope}:{window_idx}"

            existing = (
                await db.execute(
                    select(NotificationDelivery).where(
                        NotificationDelivery.notification_id == ch.id,
                        NotificationDelivery.dedup_key == dedup_key,
                    )
                )
            ).scalar_one_or_none()
            if existing is not None:
                continue

            delivery = NotificationDelivery(
                organization_id=organization_id,
                notification_id=ch.id,
                dedup_key=dedup_key,
                subject=subject[:300],
                payload_json=payload,
                status="pending",
                attempts=1,
            )
            db.add(delivery)
            await db.flush()

            try:
                config = crypto.decrypt_json(ch.encrypted_config, aad=str(organization_id))
                await self._send_to_channel(ch.channel, config, subject, payload)
                delivery.status = "delivered"
                delivery.delivered_at = utcnow()
            except Exception as exc:
                delivery.status = "failed"
                delivery.last_error = str(exc)
                delivery.next_retry_at = utcnow() + timedelta(minutes=5)

            deliveries.append(delivery)

        await db.flush()
        return deliveries

    async def retry_delivery(
        self, db: AsyncSession, delivery: NotificationDelivery
    ) -> NotificationDelivery:
        ch = (
            await db.execute(
                select(NotificationChannel).where(NotificationChannel.id == delivery.notification_id)
            )
        ).scalar_one()
        config = EnvelopeCrypto().decrypt_json(
            ch.encrypted_config, aad=str(delivery.organization_id)
        )
        delivery.attempts += 1
        try:
            await self._send_to_channel(ch.channel, config, delivery.subject, delivery.payload_json)
            delivery.status = "delivered"
            delivery.delivered_at = utcnow()
            delivery.last_error = None
            delivery.next_retry_at = None
        except Exception as exc:
            delivery.status = "failed"
            delivery.last_error = str(exc)
            backoff_mins = min(60, 2 ** min(delivery.attempts, 5))
            delivery.next_retry_at = utcnow() + timedelta(minutes=backoff_mins)
        await db.flush()
        return delivery

    async def _send_to_channel(
        self,
        channel_type: str,
        config: dict[str, Any],
        subject: str,
        payload: dict[str, Any],
    ) -> None:
        if channel_type == "email":
            await self._send_email(config["recipient"], subject, payload)
        elif channel_type == "slack":
            text_body = f"*{subject}*\n```{json.dumps(payload, indent=2, default=str)[:1800]}```"
            resp = await safe_http_request(
                "POST",
                config["webhook_url"],
                json_body={"text": text_body},
                timeout=10.0,
                allow_http=False,
            )
            resp.raise_for_status()
        elif channel_type == "teams":
            card = {
                "@type": "MessageCard",
                "@context": "http://schema.org/extensions",
                "summary": subject,
                "title": subject,
                "text": json.dumps(payload, indent=2, default=str)[:2000],
            }
            resp = await safe_http_request(
                "POST",
                config["webhook_url"],
                json_body=card,
                timeout=10.0,
                allow_http=False,
            )
            resp.raise_for_status()
        elif channel_type == "webhook":
            body_bytes = json.dumps(
                {"subject": subject, "data": payload}, default=str
            ).encode("utf-8")
            headers = {"Content-Type": "application/json"}
            if config.get("signing_secret"):
                ts = str(int(time.time()))
                headers["X-CloudSentinel-Signature"] = sign_webhook_payload(
                    config["signing_secret"], body_bytes, ts
                )
            resp = await safe_http_request(
                "POST",
                config["webhook_url"],
                headers=headers,
                data=body_bytes,
                timeout=10.0,
            )
            resp.raise_for_status()
        else:
            raise ValueError(f"Unsupported notification channel: {channel_type}")

    @staticmethod
    async def _send_email(recipient: str, subject: str, payload: dict[str, Any]) -> None:
        cfg = get_settings()
        if not cfg.smtp_host:
            raise RuntimeError(
                "SMTP_HOST is not configured; email notification delivery requires SMTP credentials."
            )

        msg = EmailMessage()
        msg["Subject"] = f"[CloudSentinel] {subject}"
        msg["From"] = cfg.smtp_from_email
        msg["To"] = recipient
        msg.set_content(json.dumps(payload, indent=2, default=str))

        def _deliver() -> None:
            with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=10) as server:
                if cfg.smtp_use_tls:
                    server.starttls()
                if cfg.smtp_username and cfg.smtp_password:
                    server.login(cfg.smtp_username, cfg.smtp_password)
                server.send_message(msg)

        await asyncio.to_thread(_deliver)
