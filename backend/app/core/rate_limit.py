"""Distributed Redis rate limiter with in-memory sliding-window fallback."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque

import redis.asyncio as aioredis

from app.core.config import get_settings


class RateLimiter:
    """Sliding-window rate limiter supporting Redis and local process fallback."""

    def __init__(self, redis_url: str | None = None) -> None:
        cfg = get_settings()
        self._redis_url = redis_url if redis_url is not None else cfg.redis_url
        self._redis: aioredis.Redis | None = None
        self._memory_windows: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def _get_redis(self) -> aioredis.Redis | None:
        if not self._redis_url:
            return None
        if self._redis is None:
            try:
                self._redis = aioredis.from_url(
                    self._redis_url,
                    encoding="utf-8",
                    decode_responses=True,
                    socket_connect_timeout=1.5,
                    socket_timeout=1.5,
                )
            except Exception:
                return None
        return self._redis

    async def is_allowed(
        self, key: str, limit: int, window_seconds: int = 60
    ) -> tuple[bool, int, int]:
        """Check and record a request. Returns (allowed, remaining, retry_after_seconds)."""
        now = time.time()
        window_start = now - window_seconds

        client = await self._get_redis()
        if client is not None:
            redis_key = f"ratelimit:{key}"
            try:
                pipe = client.pipeline()
                pipe.zremrangebyscore(redis_key, 0, window_start)
                pipe.zcard(redis_key)
                pipe.zadd(redis_key, {f"{now}:{id(pipe)}": now})
                pipe.expire(redis_key, window_seconds + 1)
                results = await pipe.execute()
                current_count = int(results[1])
                if current_count >= limit:
                    return False, 0, window_seconds
                return True, max(0, limit - current_count - 1), 0
            except Exception:
                # Fall back seamlessly to local window if Redis temporarily unavailable
                pass

        async with self._lock:
            dq = self._memory_windows[key]
            while dq and dq[0] <= window_start:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(dq[0] + window_seconds - now))
                return False, 0, retry_after
            dq.append(now)
            return True, max(0, limit - len(dq)), 0

    async def close(self) -> None:
        if self._redis is not None:
            await self._redis.aclose()
            self._redis = None


_rate_limiter: RateLimiter | None = None


def get_rate_limiter() -> RateLimiter:
    global _rate_limiter
    if _rate_limiter is None:
        _rate_limiter = RateLimiter()
    return _rate_limiter
