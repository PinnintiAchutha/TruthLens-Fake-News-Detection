"""Tests for the sliding-window rate limiter."""

from __future__ import annotations

import pytest

from truthlens.monitoring.exceptions import RateLimitExceededError
from truthlens.security.rate_limiter import SlidingWindowRateLimiter


def test_rate_limiter_enforces_and_resets() -> None:
    limiter = SlidingWindowRateLimiter()
    assert limiter.enforce("ip:1.2.3.4", limit=2, window_seconds=60) == 1
    assert limiter.enforce("ip:1.2.3.4", limit=2, window_seconds=60) == 0
    with pytest.raises(RateLimitExceededError) as exc_info:
        limiter.enforce("ip:1.2.3.4", limit=2, window_seconds=60)
    assert exc_info.value.status_code == 429

    limiter.reset("ip:1.2.3.4")
    assert limiter.enforce("ip:1.2.3.4", limit=2, window_seconds=60) == 1
