"""FastAPI application entrypoint for CloudSentinel."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.api.v1.router import api_v1_router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.core.metrics import metrics, setup_opentelemetry
from app.core.middleware import RateLimitMiddleware, SecurityHeadersMiddleware
from app.core.rate_limit import get_rate_limiter
from app.db.session import (
    dispose_engines,
    get_active_dialect,
    get_async_session_factory,
    initialize_database,
)
from app.workers.tasks import start_background_scheduler, stop_background_scheduler


@asynccontextmanager
async def lifespan(app: FastAPI):
    cfg = get_settings()
    cfg.validate_production_safety()
    configure_logging(cfg.log_level, cfg.log_format)
    setup_opentelemetry(cfg)
    await initialize_database()
    start_background_scheduler()
    yield
    await stop_background_scheduler()
    await get_rate_limiter().close()
    await dispose_engines()


def create_app() -> FastAPI:
    cfg = get_settings()
    app = FastAPI(
        title="CloudSentinel API",
        version="1.0.0",
        description=(
            "Production-grade Cloud Security Posture Management (CSPM), "
            "Threat Monitoring, Correlation, and AI-Assisted Investigation Platform."
        ),
        openapi_url=f"{cfg.api_v1_prefix}/openapi.json",
        docs_url=f"{cfg.api_v1_prefix}/docs",
        redoc_url=f"{cfg.api_v1_prefix}/redoc",
        lifespan=lifespan,
    )

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID", "X-CSRF-Token"],
    )

    app.include_router(api_v1_router, prefix=cfg.api_v1_prefix)

    @app.get("/health", tags=["Health"])
    async def health():
        return {"status": "ok", "service": "cloudsentinel-api"}

    @app.get("/ready", tags=["Health"])
    async def readiness():
        await initialize_database()
        factory = get_async_session_factory()
        async with factory() as db:
            await db.execute(text("SELECT 1"))
        return {"status": "ready", "database": "connected", "dialect": get_active_dialect()}

    @app.get("/metrics", tags=["Observability"])
    async def prometheus_metrics():
        return Response(
            content=metrics.render_prometheus(),
            media_type="text/plain; version=0.0.4",
        )

    return app


app = create_app()
