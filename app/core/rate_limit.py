"""Atomic Redis sliding-window rate limiter using a Lua script."""

from __future__ import annotations

import time
import uuid
from collections.abc import Awaitable
from dataclasses import dataclass
from typing import Any, cast

import structlog
from redis.asyncio import Redis

from app.core.exceptions import RateLimitedError

logger = structlog.get_logger(__name__)

# Atomic sliding-window log rate limiter:
# KEYS[1] = sorted-set bucket key
# ARGV[1] = current timestamp (ms)
# ARGV[2] = window size (ms)
# ARGV[3] = max allowed requests
# ARGV[4] = unique member id
# Returns: {allowed (0|1), remaining, retry_after_ms}
_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)

if count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_ms = window
    if oldest and #oldest == 2 then
        retry_ms = math.max(1000, math.floor((tonumber(oldest[2]) + window) - now))
    end
    return {0, 0, retry_ms}
end

redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window)
local remaining = math.max(0, limit - (count + 1))
return {1, remaining, 0}
"""


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int

    def to_headers(self) -> dict[str, str]:
        headers = {
            "X-RateLimit-Limit": str(self.limit),
            "X-RateLimit-Remaining": str(self.remaining),
        }
        if not self.allowed:
            headers["Retry-After"] = str(self.retry_after_seconds)
        return headers


async def check_sliding_window(
    redis_client: Redis,
    *,
    key: str,
    limit: int,
    window_seconds: int,
) -> RateLimitResult:
    """Atomically check & record a hit in a Redis sliding-window rate-limit bucket."""
    now_ms = int(time.time() * 1000)
    window_ms = window_seconds * 1000
    member = f"{now_ms}:{uuid.uuid4().hex}"

    raw: Any = await cast(
        Awaitable[Any],
        redis_client.eval(
            _SLIDING_WINDOW_LUA,
            1,
            key,
            str(now_ms),
            str(window_ms),
            str(limit),
            member,
        ),
    )
    allowed = int(raw[0]) == 1
    remaining = int(raw[1])
    retry_after_ms = int(raw[2])
    retry_after_seconds = max(1, (retry_after_ms + 999) // 1000) if not allowed else 0

    return RateLimitResult(
        allowed=allowed,
        limit=limit,
        remaining=remaining,
        retry_after_seconds=retry_after_seconds,
    )


async def enforce_rate_limit(
    redis_client: Redis | None,
    *,
    enabled: bool,
    key: str,
    limit: int,
    window_seconds: int,
) -> RateLimitResult:
    """Check sliding window and raise RFC 9457 429 on exceed."""
    if not enabled or redis_client is None:
        return RateLimitResult(allowed=True, limit=limit, remaining=limit, retry_after_seconds=0)

    try:
        result = await check_sliding_window(
            redis_client,
            key=key,
            limit=limit,
            window_seconds=window_seconds,
        )
    except Exception as exc:
        logger.warning("rate_limit_redis_unavailable", key=key, error=type(exc).__name__)
        return RateLimitResult(allowed=True, limit=limit, remaining=limit, retry_after_seconds=0)

    if not result.allowed:
        raise RateLimitedError(
            "Rate limit exceeded. Please retry after the indicated wait period.",
            headers=result.to_headers(),
        )
    return result
