"""Celery application configuration with retry queues, DLQ routing, and Beat schedules."""

from __future__ import annotations

from celery import Celery
from kombu import Exchange, Queue

from app.core.config import get_settings

cfg = get_settings()

celery_app = Celery(
    "cloudsentinel",
    broker=cfg.celery_broker_url,
    backend=cfg.celery_result_backend,
    include=["app.workers.tasks"],
)

default_exchange = Exchange("cloudsentinel", type="direct")
dlq_exchange = Exchange("cloudsentinel.dlq", type="direct")

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    task_always_eager=cfg.celery_task_always_eager,
    task_default_queue="default",
    task_queues=(
        Queue("default", default_exchange, routing_key="default"),
        Queue("scans", default_exchange, routing_key="scans"),
        Queue("notifications", default_exchange, routing_key="notifications"),
        Queue("reports", default_exchange, routing_key="reports"),
        Queue("dlq", dlq_exchange, routing_key="dlq"),
    ),
    task_routes={
        "app.workers.tasks.run_cloud_account_scan": {"queue": "scans"},
        "app.workers.tasks.sync_threat_feed_task": {"queue": "scans"},
        "app.workers.tasks.retry_pending_notifications": {"queue": "notifications"},
        "app.workers.tasks.enforce_retention_policies": {"queue": "default"},
    },
    beat_schedule={
        "dispatch-scheduled-cloud-scans": {
            "task": "app.workers.tasks.dispatch_due_scheduled_jobs",
            "schedule": 300.0,
        },
        "retry-failed-notifications": {
            "task": "app.workers.tasks.retry_pending_notifications",
            "schedule": 120.0,
        },
        "enforce-data-retention": {
            "task": "app.workers.tasks.enforce_retention_policies",
            "schedule": 86400.0,
        },
    },
)
