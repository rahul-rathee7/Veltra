"""Unit tests for fail-fast configuration validation."""

from __future__ import annotations

import base64

import pytest
from pydantic import SecretStr, ValidationError

from app.core.config import Settings
from tests.conftest import make_test_crypto_env


def _base_kwargs() -> dict[str, object]:
    crypto = make_test_crypto_env()
    return {
        "DATABASE_URL": "postgresql+asyncpg://veltro_app:pw@localhost:5432/veltro",
        "DATABASE_MIGRATION_URL": "postgresql+asyncpg://veltro_owner:pw@localhost:5432/veltro",
        "REDIS_URL": "redis://localhost:6379/0",
        "ED25519_PRIVATE_KEY": SecretStr(crypto["ED25519_PRIVATE_KEY"]),
        "ED25519_PUBLIC_KEY": crypto["ED25519_PUBLIC_KEY"],
        "ENCRYPTION_KEY": SecretStr(crypto["ENCRYPTION_KEY"]),
        "CSRF_SECRET_KEY": SecretStr(crypto["CSRF_SECRET_KEY"]),
    }


def test_valid_settings_and_cors_parsing() -> None:
    kwargs = _base_kwargs()
    kwargs["CORS_ORIGINS"] = "https://app.veltro.dev, http://localhost:3000"
    cfg = Settings(**kwargs)  # type: ignore[arg-type]
    assert cfg.CORS_ORIGINS == ["https://app.veltro.dev", "http://localhost:3000"]
    assert cfg.DB_POOL_SIZE == 10
    assert cfg.DB_MAX_OVERFLOW == 10
    assert cfg.DB_POOL_RECYCLE == 1800
    assert cfg.DB_POOL_PRE_PING is True


def test_rejects_short_encryption_key() -> None:
    kwargs = _base_kwargs()
    kwargs["ENCRYPTION_KEY"] = SecretStr(base64.b64encode(b"too-short").decode("ascii"))
    with pytest.raises(ValidationError, match="32 bytes"):
        Settings(**kwargs)  # type: ignore[arg-type]


def test_rejects_invalid_ed25519_key() -> None:
    kwargs = _base_kwargs()
    kwargs["ED25519_PRIVATE_KEY"] = SecretStr(base64.b64encode(b"not-a-key").decode("ascii"))
    with pytest.raises(ValidationError, match="Ed25519"):
        Settings(**kwargs)  # type: ignore[arg-type]


def test_rejects_non_postgres_url() -> None:
    kwargs = _base_kwargs()
    kwargs["DATABASE_URL"] = "sqlite+aiosqlite:///test.db"
    with pytest.raises(ValidationError, match="postgresql"):
        Settings(**kwargs)  # type: ignore[arg-type]


def test_rejects_placeholder_csrf_secret() -> None:
    kwargs = _base_kwargs()
    kwargs["CSRF_SECRET_KEY"] = SecretStr(base64.b64encode(b"short").decode("ascii"))
    with pytest.raises(ValidationError, match="32 bytes"):
        Settings(**kwargs)  # type: ignore[arg-type]
