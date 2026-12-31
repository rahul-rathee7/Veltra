"""Unit tests for structlog PII/secret redaction processor."""

from __future__ import annotations

from app.core.logging import REDACTED, redact_sensitive_fields


def test_redacts_top_level_and_nested_sensitive_keys() -> None:
    event: dict[str, object] = {
        "event": "user_updated",
        "tenant_id": "91d0f3aa-0000-0000-0000-000000000001",
        "password": "super-secret-password",
        "Authorization": "Bearer abc.def.ghi",
        "salary_enc": "v1:ciphertext",
        "headers": {
            "X-CSRF-Token": "csrf-val",
            "Cookie": "refresh=xyz",
            "User-Agent": "pytest",
        },
        "items": [
            {"tax_id": "123-45-6789", "label": "ok"},
        ],
    }

    cleaned = redact_sensitive_fields(None, "info", event)

    assert cleaned["event"] == "user_updated"
    assert cleaned["tenant_id"] == "91d0f3aa-0000-0000-0000-000000000001"
    assert cleaned["password"] == REDACTED
    assert cleaned["Authorization"] == REDACTED
    assert cleaned["salary_enc"] == REDACTED
    assert cleaned["headers"] == {
        "X-CSRF-Token": REDACTED,
        "Cookie": REDACTED,
        "User-Agent": "pytest",
    }
    assert cleaned["items"] == [{"tax_id": REDACTED, "label": "ok"}]
