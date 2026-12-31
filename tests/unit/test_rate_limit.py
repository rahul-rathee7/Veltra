"""Unit tests for Redis sliding-window rate limiter and 429 enforcement."""

from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from app.core.exceptions import RateLimitedError
from app.core.rate_limit import check_sliding_window, enforce_rate_limit


async def test_sliding_window_allowed_and_blocked() -> None:
    fake_redis = AsyncMock()
    fake_redis.eval.return_value = [1, 4, 0]

    res = await check_sliding_window(
        fake_redis, key="veltro:g:rl:login:abc", limit=5, window_seconds=60
    )
    assert res.allowed is True
    assert res.remaining == 4
    assert res.to_headers() == {"X-RateLimit-Limit": "5", "X-RateLimit-Remaining": "4"}

    fake_redis.eval.return_value = [0, 0, 12500]
    with pytest.raises(RateLimitedError) as exc_info:
        await enforce_rate_limit(
            fake_redis,
            enabled=True,
            key="veltro:g:rl:login:abc",
            limit=5,
            window_seconds=60,
        )
    assert exc_info.value.status_code == 429
    assert exc_info.value.headers is not None
    assert exc_info.value.headers["Retry-After"] == "13"
    assert exc_info.value.headers["X-RateLimit-Remaining"] == "0"
