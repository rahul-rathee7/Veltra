"""Async Redis client pool, tenant-namespaced key helpers, and readiness probe."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

from redis.asyncio import Redis

from app.core.config import Settings

_redis_client: Redis | None = None
_key_prefix: str = "veltro"


def init_redis(settings: Settings) -> Redis:
    """Initialize async Redis pool during application lifespan startup."""
    global _redis_client, _key_prefix
    _key_prefix = settings.REDIS_KEY_PREFIX
    _redis_client = Redis.from_url(
        settings.REDIS_URL,
        encoding="utf-8",
        decode_responses=True,
        socket_connect_timeout=settings.REDIS_HEALTH_TIMEOUT,
        socket_timeout=settings.REDIS_HEALTH_TIMEOUT,
        health_check_interval=30,
    )
    return _redis_client


def get_redis() -> Redis:
    """Return initialized async Redis client."""
    if _redis_client is None:
        raise RuntimeError("Redis client is not initialized. Call init_redis() first.")
    return _redis_client


async def close_redis() -> None:
    """Close global Redis pool gracefully during shutdown."""
    global _redis_client
    if _redis_client is not None:
        await _redis_client.aclose()
    _redis_client = None


def tenant_key(company_id: uuid.UUID, *parts: str, prefix: str | None = None) -> str:
    """Build a collision-free tenant-namespaced Redis key: `{prefix}:t:{cid}:{parts...}`."""
    cleaned = [part.strip(":") for part in parts if part.strip(":")]
    if not cleaned:
        raise ValueError("tenant_key requires at least one key segment")
    effective_prefix = prefix if prefix is not None else _key_prefix
    return f"{effective_prefix}:t:{company_id}:{':'.join(cleaned)}"


def global_key(*parts: str, prefix: str | None = None) -> str:
    """Build a non-tenant Redis key (e.g., anonymous IP rate-limit buckets)."""
    cleaned = [part.strip(":") for part in parts if part.strip(":")]
    if not cleaned:
        raise ValueError("global_key requires at least one key segment")
    effective_prefix = prefix if prefix is not None else _key_prefix
    return f"{effective_prefix}:g:{':'.join(cleaned)}"


async def check_redis_health(timeout_seconds: float = 2.0) -> bool:
    """Run a PING check against Redis with a bounded timeout."""
    if _redis_client is None:
        return False

    try:
        async with asyncio.timeout(timeout_seconds):
            response: Any = await _redis_client.ping()
            return bool(response)
    except Exception:
        return False
