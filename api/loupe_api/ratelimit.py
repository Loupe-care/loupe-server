from __future__ import annotations

import math
import threading
import time
from collections import deque
from typing import Callable

from fastapi import Depends, HTTPException, Request, status

from loupe_api.config import Settings
from loupe_api.security import get_app_settings


class InMemoryRateLimiter:
    """Thread-safe sliding-window in-memory rate limiter."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def check(
        self, key: str, *, limit: int, window_seconds: int
    ) -> tuple[bool, int]:
        """Record a hit for `key` if under `limit` within `window_seconds`.

        Returns `(allowed, retry_after_seconds)`.
        """
        now = self._clock()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = max(1, int(math.ceil(window_seconds - (now - bucket[0]))))
                return False, retry_after

            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all rate-limit buckets."""
        with self._lock:
            self._buckets.clear()


def rate_limit(scope: str, *, bucket: str = "auth"):
    """FastAPI dependency enforcing per-client-IP sliding-window rate limits."""

    def _dep(
        request: Request,
        settings: Settings = Depends(get_app_settings),
    ) -> None:
        if not settings.rate_limit_enabled:
            return
        limiter: InMemoryRateLimiter | None = getattr(
            request.app.state, "rate_limiter", None
        )
        if limiter is None:
            return

        limit = (
            settings.rate_limit_ai_max
            if bucket == "ai"
            else settings.rate_limit_auth_max
        )
        if limit <= 0:
            return

        client_ip = request.client.host if request.client else "unknown"
        key = f"{scope}:{client_ip}"
        allowed, retry_after = limiter.check(
            key, limit=limit, window_seconds=settings.rate_limit_window_seconds
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests; please try again later",
                headers={"Retry-After": str(retry_after)},
            )

    return _dep
