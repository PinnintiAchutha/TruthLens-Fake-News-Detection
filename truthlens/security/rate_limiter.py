"""Thread-safe sliding-window in-memory rate limiter for TruthLens."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from truthlens.monitoring.exceptions import RateLimitExceededError


class SlidingWindowRateLimiter:
    """Sliding-window rate limiter keyed by client identifier and route scope."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, *, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        """Record an attempt if under limit; return (allowed, remaining)."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                return False, 0
            bucket.append(now)
            return True, max(0, limit - len(bucket))

    def enforce(self, key: str, *, limit: int, window_seconds: int = 60) -> int:
        """Enforce rate limit or raise RateLimitExceededError."""
        allowed, remaining = self.check(key, limit=limit, window_seconds=window_seconds)
        if not allowed:
            raise RateLimitExceededError(
                f"Rate limit exceeded ({limit} requests per {window_seconds}s).",
                details={"key": key, "limit": limit, "window_seconds": window_seconds},
            )
        return remaining

    def reset(self, key: str | None = None) -> None:
        """Clear rate-limit counters for a single key or all keys."""
        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)


rate_limiter = SlidingWindowRateLimiter()
