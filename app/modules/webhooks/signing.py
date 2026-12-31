"""Replay-safe HMAC-SHA256 outbound webhook signing and verification (Blueprint Section 08)."""

from __future__ import annotations

import hmac
import time

from app.core.security import sign_hmac_sha256

WEBHOOK_TOLERANCE_SECONDS = 300  # 5 minutes anti-replay window


def sign_webhook_payload(*, secret: str, timestamp: int, raw_body: str) -> str:
    """Compute `v1=<hex>` header value over `f'{timestamp}.{raw_body}'`."""
    message = f"{timestamp}.{raw_body}"
    digest = sign_hmac_sha256(secret.encode("utf-8"), message)
    return f"v1={digest}"


def verify_webhook_signature(
    *,
    secret: str,
    timestamp: int,
    raw_body: str,
    signature_header: str,
    now_ts: int | None = None,
    tolerance_seconds: int = WEBHOOK_TOLERANCE_SECONDS,
) -> bool:
    """Verify webhook signature with constant-time compare and replay timestamp window."""
    current = now_ts if now_ts is not None else int(time.time())
    if abs(current - timestamp) > tolerance_seconds:
        return False
    expected = sign_webhook_payload(secret=secret, timestamp=timestamp, raw_body=raw_body)
    return hmac.compare_digest(expected, signature_header.strip())


def compute_backoff_seconds(attempt: int) -> int:
    """Exponential retry backoff: 30s, 2m, 8m, 30m, 2h, 6h (capped at 6h)."""
    schedule = (30, 120, 480, 1800, 7200, 21600)
    idx = max(0, min(attempt - 1, len(schedule) - 1))
    return schedule[idx]
