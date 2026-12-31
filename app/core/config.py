"""Typed environment configuration with fail-fast secret validation."""

from __future__ import annotations

import base64
import binascii
from functools import lru_cache
from typing import Annotated, Literal

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


def _decode_b64(raw: str, field_name: str) -> bytes:
    try:
        return base64.b64decode(raw.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be valid base64") from exc


class Settings(BaseSettings):
    """Application settings loaded from environment / .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # Application
    APP_NAME: str = "Veltro"
    ENV: Literal["development", "test", "staging", "production"] = "development"
    DEBUG: bool = False
    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    LOG_FORMAT: Literal["json", "console"] = "json"
    API_V1_PREFIX: str = "/api/v1"

    CORS_ORIGINS: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:3000"]
    )
    MAX_REQUEST_BODY_BYTES: int = Field(default=2 * 1024 * 1024, ge=1024)

    # PostgreSQL 16 (runtime RLS role + separate migration owner role)
    DATABASE_URL: str
    DATABASE_MIGRATION_URL: str
    DB_POOL_SIZE: int = Field(default=10, ge=1, le=100)
    DB_MAX_OVERFLOW: int = Field(default=10, ge=0, le=100)
    DB_POOL_TIMEOUT: int = Field(default=30, ge=1)
    DB_POOL_RECYCLE: int = Field(default=1800, ge=60)
    DB_POOL_PRE_PING: bool = True
    DB_HEALTH_TIMEOUT: float = Field(default=2.0, gt=0.1, le=30.0)

    # Redis 7
    REDIS_URL: str
    REDIS_KEY_PREFIX: str = "veltro"
    REDIS_HEALTH_TIMEOUT: float = Field(default=2.0, gt=0.1, le=30.0)

    # Cryptography
    ED25519_PRIVATE_KEY: SecretStr
    ED25519_PUBLIC_KEY: str
    ENCRYPTION_KEY: SecretStr
    ENCRYPTION_KEY_ID: str = Field(default="k1", min_length=1, max_length=16)
    CSRF_SECRET_KEY: SecretStr

    # Email (Mailpit in local dev)
    SMTP_HOST: str = "localhost"
    SMTP_PORT: int = Field(default=1125, ge=1, le=65535)
    EMAIL_FROM: str = "noreply@veltro.local"
    FRONTEND_URL: str = "http://localhost:3000"

    # Cloudinary Direct Signed Uploads (Phase 4)
    CLOUDINARY_CLOUD_NAME: str = ""
    CLOUDINARY_API_KEY: str = ""
    CLOUDINARY_API_SECRET: SecretStr = SecretStr("")
    MEDIA_MAX_BYTES: int = Field(default=10 * 1024 * 1024, ge=1024)
    MEDIA_SIGNATURE_TTL_SECONDS: int = Field(default=300, ge=30, le=3600)

    # Auth, Sessions, Cookies & Rate Limits (Phase 2)
    ACCESS_TOKEN_TTL_SECONDS: int = Field(default=900, ge=60, le=3600)
    REFRESH_TOKEN_TTL_SECONDS: int = Field(default=604800, ge=300, le=2592000)
    MFA_CHALLENGE_TTL_SECONDS: int = Field(default=300, ge=60, le=900)
    EMAIL_VERIFY_TTL_SECONDS: int = Field(default=86400, ge=300, le=604800)
    PASSWORD_RESET_TTL_SECONDS: int = Field(default=3600, ge=300, le=86400)
    LOGIN_MAX_ATTEMPTS: int = Field(default=5, ge=1, le=20)
    LOGIN_LOCKOUT_SECONDS: int = Field(default=900, ge=60, le=86400)
    COOKIE_SECURE: bool | None = None
    COOKIE_DOMAIN: str | None = None
    REFRESH_COOKIE_NAME: str = "veltro_refresh"
    CSRF_COOKIE_NAME: str = "veltro_csrf"
    RATE_LIMIT_ENABLED: bool = True

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def _parse_cors_origins(cls, value: str | list[str]) -> list[str]:
        if isinstance(value, str):
            origins = [item.strip() for item in value.split(",") if item.strip()]
            if not origins:
                raise ValueError("CORS_ORIGINS cannot be empty")
            return origins
        return value

    @field_validator("DATABASE_URL", "DATABASE_MIGRATION_URL")
    @classmethod
    def _validate_postgres_url(cls, value: str) -> str:
        if not value.startswith(("postgresql+asyncpg://", "postgresql://")):
            raise ValueError("Database URL must use postgresql+asyncpg:// or postgresql://")
        return value

    @field_validator("REDIS_URL")
    @classmethod
    def _validate_redis_url(cls, value: str) -> str:
        if not value.startswith(("redis://", "rediss://")):
            raise ValueError("REDIS_URL must use redis:// or rediss://")
        return value

    @field_validator("ED25519_PRIVATE_KEY")
    @classmethod
    def _validate_ed25519_private_key(cls, value: SecretStr) -> SecretStr:
        raw = _decode_b64(value.get_secret_value(), "ED25519_PRIVATE_KEY")
        try:
            key = serialization.load_der_private_key(raw, password=None)
        except ValueError as exc:
            raise ValueError("ED25519_PRIVATE_KEY must be a valid PKCS#8 DER Ed25519 key") from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("ED25519_PRIVATE_KEY must be an Ed25519 private key")
        return value

    @field_validator("ED25519_PUBLIC_KEY")
    @classmethod
    def _validate_ed25519_public_key(cls, value: str) -> str:
        raw = _decode_b64(value, "ED25519_PUBLIC_KEY")
        try:
            key = serialization.load_der_public_key(raw)
        except ValueError as exc:
            raise ValueError(
                "ED25519_PUBLIC_KEY must be a valid SubjectPublicKeyInfo DER Ed25519 key"
            ) from exc
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("ED25519_PUBLIC_KEY must be an Ed25519 public key")
        return value

    @field_validator("ENCRYPTION_KEY")
    @classmethod
    def _validate_encryption_key(cls, value: SecretStr) -> SecretStr:
        raw = _decode_b64(value.get_secret_value(), "ENCRYPTION_KEY")
        if len(raw) != 32:
            raise ValueError("ENCRYPTION_KEY must decode to exactly 32 bytes (AES-256)")
        return value

    @field_validator("CSRF_SECRET_KEY")
    @classmethod
    def _validate_csrf_secret_key(cls, value: SecretStr) -> SecretStr:
        raw = _decode_b64(value.get_secret_value(), "CSRF_SECRET_KEY")
        if len(raw) < 32:
            raise ValueError("CSRF_SECRET_KEY must decode to at least 32 bytes")
        return value

    @property
    def is_production(self) -> bool:
        return self.ENV == "production"

    @property
    def cookie_secure_effective(self) -> bool:
        if self.COOKIE_SECURE is not None:
            return self.COOKIE_SECURE
        return self.is_production


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings (call get_settings.cache_clear() in tests)."""
    return Settings()
