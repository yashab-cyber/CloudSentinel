"""In-process sliding-window rate limiter using asyncio synchronization."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque


class RateLimiter:
    """Thread-safe / coroutine-safe sliding-window rate limiter."""

    def __init__(self, *_args, **_kwargs) -> None:
        self._memory_windows: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def is_allowed(
        self, key: str, limit: int, window_seconds: int = 60
    ) -> tuple[bool, int, int]:
        """Check and record a request. Returns (allowed, remaining, retry_after_seconds)."""
        now = time.time()
        window_start = now - window_seconds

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
        async with self._lock:
            self._memory_windows.clear()


_rate_limiter: RateLimiter | None = None


def get_rate_limiter() -> RateLimiter:
    global _rate_limiter
    if _rate_limiter is None:
        _rate_limiter = RateLimiter()
    return _rate_limiter
