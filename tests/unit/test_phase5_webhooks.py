"""Unit tests for Phase 5 webhook HMAC-SHA256 signing, replay window & retry backoff."""

from __future__ import annotations

import time

from app.modules.webhooks.signing import (
    compute_backoff_seconds,
    sign_webhook_payload,
    verify_webhook_signature,
)


def test_webhook_hmac_signature_and_replay_window() -> None:
    secret = "whsec_test_secret_123"
    body = '{"event":"webhook.test"}'
    now = int(time.time())

    sig = sign_webhook_payload(secret=secret, timestamp=now, raw_body=body)
    assert sig.startswith("v1=")
    assert verify_webhook_signature(
        secret=secret,
        timestamp=now,
        raw_body=body,
        signature_header=sig,
        now_ts=now,
    )

    # Tampered body fails
    assert not verify_webhook_signature(
        secret=secret,
        timestamp=now,
        raw_body='{"event":"tampered"}',
        signature_header=sig,
        now_ts=now,
    )

    # Wrong secret fails
    assert not verify_webhook_signature(
        secret="whsec_other",
        timestamp=now,
        raw_body=body,
        signature_header=sig,
        now_ts=now,
    )

    # Stale timestamp (> 5 min old) rejected against replay attacks
    assert not verify_webhook_signature(
        secret=secret,
        timestamp=now - 301,
        raw_body=body,
        signature_header=sign_webhook_payload(secret=secret, timestamp=now - 301, raw_body=body),
        now_ts=now,
    )


def test_exponential_backoff_schedule() -> None:
    assert compute_backoff_seconds(1) == 30
    assert compute_backoff_seconds(2) == 120
    assert compute_backoff_seconds(3) == 480
    assert compute_backoff_seconds(4) == 1800
    assert compute_backoff_seconds(5) == 7200
    assert compute_backoff_seconds(6) == 21600
    assert compute_backoff_seconds(99) == 21600
