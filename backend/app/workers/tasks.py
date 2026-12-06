"""In-process asyncio background tasks, retries, dead-letter logging, and periodic scheduler."""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, select

from app.adapters.notifications.dispatcher import NotificationDispatcher
from app.core.config import get_settings
from app.db.base import utcnow
from app.db.models import (
    AuditLog,
    CloudAccount,
    CloudEvent,
    NotificationDelivery,
    OrganizationSettings,
    ResourceSnapshot,
    ScheduledScan,
    ThreatFeed,
)
from app.db.session import get_async_session_factory, initialize_database
from app.engines.reporting.engine import ReportingEngine
from app.engines.threat_intel.engine import ThreatIntelEngine
from app.services.scan_orchestrator import CloudScanValidationError, ScanOrchestrator

logger = logging.getLogger(__name__)

_scheduler_task: asyncio.Task[None] | None = None
_active_background_tasks: set[asyncio.Task[Any]] = set()
_last_retention_run_at: float = 0.0


def record_dead_letter(task_name: str, payload: dict[str, Any], error: str) -> dict[str, Any]:
    """Record a permanent background task failure after retries are exhausted."""
    logger.error("Dead-letter task=%s payload=%s error=%s", task_name, payload, error)
    return {"task": task_name, "error": error, "recorded_at": utcnow().isoformat()}


async def _scan_account_async(account_id: str) -> dict[str, Any]:
    await initialize_database()
    factory = get_async_session_factory()
    async with factory() as db:
        account = (
            await db.execute(
                select(CloudAccount).where(CloudAccount.id == uuid.UUID(account_id))
            )
        ).scalar_one_or_none()
        if account is None:
            return {"status": "not_found", "account_id": account_id}
        try:
            res = await ScanOrchestrator().scan_cloud_account(db, account)
            await db.commit()
            return {
                "status": res.status,
                "discovered_assets": res.discovered_assets,
                "open_findings": res.open_findings,
                "incidents_correlated": res.incidents_correlated,
                "posture_score": res.posture_score,
            }
        except CloudScanValidationError:
            await db.commit()
            raise
        except Exception as exc:
            account.status = "error"
            account.health_message = str(exc)
            await db.commit()
            raise


async def run_cloud_account_scan_async(
    account_id: str,
    *,
    max_retries: int | None = None,
    base_backoff_seconds: float = 1.0,
) -> dict[str, Any]:
    """Run an account scan asynchronously with transient retries (never retrying invalid creds)."""
    retries = get_settings().background_scan_max_retries if max_retries is None else max_retries
    attempt = 0
    while True:
        try:
            return await _scan_account_async(account_id)
        except CloudScanValidationError:
            raise
        except (RuntimeError, ConnectionError, TimeoutError) as exc:
            if attempt >= retries:
                record_dead_letter("run_cloud_account_scan", {"account_id": account_id}, str(exc))
                raise
            delay = min(base_backoff_seconds * (2**attempt), 30.0)
            attempt += 1
            logger.warning(
                "Retrying background scan for account %s (attempt %s/%s) in %.1fs: %s",
                account_id,
                attempt,
                retries,
                delay,
                exc,
            )
            await asyncio.sleep(delay)
        except Exception as exc:
            record_dead_letter("run_cloud_account_scan", {"account_id": account_id}, str(exc))
            raise


async def run_cloud_account_scan_background(account_id: str) -> None:
    """Safe entrypoint for FastAPI BackgroundTasks (logs failures without crashing server)."""
    try:
        await run_cloud_account_scan_async(account_id)
    except Exception as exc:
        logger.warning("Background scan failed for account %s: %s", account_id, exc)


def _track_background_coro(coro: Any) -> asyncio.Task[Any]:
    task = asyncio.create_task(coro)
    _active_background_tasks.add(task)
    task.add_done_callback(_active_background_tasks.discard)
    return task


async def sync_threat_feed_async(feed_id: str) -> int:
    await initialize_database()
    factory = get_async_session_factory()
    async with factory() as db:
        feed = (
            await db.execute(select(ThreatFeed).where(ThreatFeed.id == uuid.UUID(feed_id)))
        ).scalar_one_or_none()
        if feed is None:
            return 0
        count = await ThreatIntelEngine().sync_feed(db, feed)
        await db.commit()
        return count


async def retry_pending_notifications_async() -> int:
    await initialize_database()
    factory = get_async_session_factory()
    async with factory() as db:
        now = utcnow()
        failed = (
            await db.execute(
                select(NotificationDelivery).where(
                    NotificationDelivery.status == "failed",
                    NotificationDelivery.attempts < 5,
                    NotificationDelivery.next_retry_at <= now,
                )
            )
        ).scalars().all()
        dispatcher = NotificationDispatcher()
        for item in failed:
            await dispatcher.retry_delivery(db, item)
        await db.commit()
        return len(failed)


async def dispatch_due_scheduled_jobs_async() -> int:
    await initialize_database()
    factory = get_async_session_factory()
    async with factory() as db:
        now = utcnow()
        due = (
            await db.execute(
                select(ScheduledScan).where(
                    ScheduledScan.enabled.is_(True),
                    (ScheduledScan.next_run_at.is_(None) | (ScheduledScan.next_run_at <= now)),
                )
            )
        ).scalars().all()

        dispatched = 0
        for job in due:
            if job.job_type == "full_scan" and job.cloud_account_id:
                _track_background_coro(
                    run_cloud_account_scan_background(str(job.cloud_account_id))
                )
            elif job.job_type == "scheduled_report":
                await ReportingEngine().generate_report(
                    db,
                    organization_id=job.organization_id,
                    created_by_id=None,
                    report_type=job.config_json.get("report_type", "posture"),
                    title=f"Scheduled: {job.name}",
                    fmt=job.config_json.get("format", "pdf"),
                )
            job.last_run_at = now
            job.next_run_at = now + timedelta(hours=1)
            dispatched += 1
        await db.commit()
        return dispatched


async def enforce_retention_policies_async() -> dict[str, int]:
    await initialize_database()
    factory = get_async_session_factory()
    deleted_counts = {"events": 0, "snapshots": 0, "audit_logs": 0}
    async with factory() as db:
        orgs = (await db.execute(select(OrganizationSettings))).scalars().all()
        now = utcnow()
        for cfg in orgs:
            ev_cutoff = now - timedelta(days=cfg.retention_events_days)
            snap_cutoff = now - timedelta(days=cfg.retention_snapshots_days)
            audit_cutoff = now - timedelta(days=cfg.retention_audit_days)

            r1 = await db.execute(
                delete(CloudEvent).where(
                    CloudEvent.organization_id == cfg.organization_id,
                    CloudEvent.event_time < ev_cutoff,
                )
            )
            r2 = await db.execute(
                delete(ResourceSnapshot).where(
                    ResourceSnapshot.organization_id == cfg.organization_id,
                    ResourceSnapshot.captured_at < snap_cutoff,
                )
            )
            r3 = await db.execute(
                delete(AuditLog).where(
                    AuditLog.organization_id == cfg.organization_id,
                    AuditLog.created_at < audit_cutoff,
                )
            )
            deleted_counts["events"] += r1.rowcount or 0
            deleted_counts["snapshots"] += r2.rowcount or 0
            deleted_counts["audit_logs"] += r3.rowcount or 0
        await db.commit()
    return deleted_counts


async def _scheduler_loop(interval_seconds: int) -> None:
    """Periodic in-process maintenance loop (replaces external Celery Beat)."""
    global _last_retention_run_at
    loop = asyncio.get_running_loop()
    interval = max(15, interval_seconds)
    while True:
        try:
            await asyncio.sleep(interval)
            await dispatch_due_scheduled_jobs_async()
            await retry_pending_notifications_async()
            now_mono = loop.time()
            if now_mono - _last_retention_run_at >= 86400:
                await enforce_retention_policies_async()
                _last_retention_run_at = now_mono
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.warning("Background scheduler tick error: %s", exc)


def start_background_scheduler() -> None:
    """Start the built-in asyncio periodic scheduler when enabled."""
    global _scheduler_task
    cfg = get_settings()
    if not cfg.background_scheduler_enabled or cfg.app_env == "test":
        return
    if _scheduler_task is None or _scheduler_task.done():
        _scheduler_task = asyncio.create_task(
            _scheduler_loop(cfg.background_scheduler_interval_seconds)
        )
        logger.info(
            "Started built-in asyncio background scheduler (interval=%ss)",
            cfg.background_scheduler_interval_seconds,
        )


async def stop_background_scheduler() -> None:
    """Stop periodic scheduler and await pending in-process background tasks cleanly."""
    global _scheduler_task
    if _scheduler_task is not None and not _scheduler_task.done():
        _scheduler_task.cancel()
        try:
            await _scheduler_task
        except asyncio.CancelledError:
            pass
    _scheduler_task = None

    if _active_background_tasks:
        for task in list(_active_background_tasks):
            if not task.done():
                task.cancel()
        await asyncio.gather(*_active_background_tasks, return_exceptions=True)
        _active_background_tasks.clear()
