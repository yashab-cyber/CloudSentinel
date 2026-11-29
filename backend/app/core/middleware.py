"""Security HTTP headers, request size guards, rate limiting, and request tracing middleware."""

from __future__ import annotations

import time
import uuid

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from app.core.config import get_settings
from app.core.metrics import metrics
from app.core.rate_limit import get_rate_limiter


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach hardened security headers to every HTTP response."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request.state.request_id = request_id

        cfg = get_settings()
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > cfg.max_request_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "detail": f"Request payload exceeds limit of {cfg.max_request_bytes} bytes"
                        },
                    )
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header"})

        start = time.perf_counter()
        response = await call_next(request)
        duration = time.perf_counter() - start

        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'self'"
        )
        if cfg.enable_hsts:
            response.headers["Strict-Transport-Security"] = (
                "max-age=63072000; includeSubDomains; preload"
            )

        route_label = request.url.path
        metrics.inc_counter(
            "cloudsentinel_http_requests_total",
            labels={"method": request.method, "status": str(response.status_code)},
        )
        metrics.observe_duration(
            "cloudsentinel_http_request_duration_seconds",
            duration,
            labels={"method": request.method, "path": route_label[:64]},
        )
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Apply per-IP / per-path sliding-window rate limits."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.url.path in ("/health", "/ready", "/metrics"):
            return await call_next(request)

        cfg = get_settings()
        client_ip = request.client.host if request.client else "unknown"
        is_auth_route = request.url.path.startswith(f"{cfg.api_v1_prefix}/auth/")
        limit = cfg.auth_rate_limit_per_minute if is_auth_route else cfg.rate_limit_requests_per_minute
        bucket = f"{'auth' if is_auth_route else 'api'}:{client_ip}"

        allowed, remaining, retry_after = await get_rate_limiter().is_allowed(
            bucket, limit=limit, window_seconds=60
        )
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Retry later."},
                headers={"Retry-After": str(retry_after)},
            )

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response
