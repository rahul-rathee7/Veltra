"""Shared pytest fixtures for Veltro Phase 1 tests."""

from __future__ import annotations

import base64
import secrets
from collections.abc import AsyncIterator

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr

from app.core.config import Settings, get_settings
from app.main import create_app


def make_test_crypto_env() -> dict[str, str]:
    """Generate fresh throwaway crypto keys for isolated test runs."""
    private_key = Ed25519PrivateKey.generate()
    private_der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return {
        "ED25519_PRIVATE_KEY": base64.b64encode(private_der).decode("ascii"),
        "ED25519_PUBLIC_KEY": base64.b64encode(public_der).decode("ascii"),
        "ENCRYPTION_KEY": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
        "ENCRYPTION_KEY_ID": "t1",
        "CSRF_SECRET_KEY": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
    }


@pytest.fixture()
def test_settings() -> Settings:
    crypto = make_test_crypto_env()
    return Settings(
        APP_NAME="VeltroTest",
        ENV="test",
        DEBUG=False,
        LOG_LEVEL="INFO",
        LOG_FORMAT="json",
        CORS_ORIGINS=["http://localhost:3000"],
        MAX_REQUEST_BODY_BYTES=4096,
        DATABASE_URL="postgresql+asyncpg://veltro_app:test@localhost:5432/veltro_test",
        DATABASE_MIGRATION_URL="postgresql+asyncpg://veltro_owner:test@localhost:5432/veltro_test",
        REDIS_URL="redis://localhost:6379/15",
        ED25519_PRIVATE_KEY=SecretStr(crypto["ED25519_PRIVATE_KEY"]),
        ED25519_PUBLIC_KEY=crypto["ED25519_PUBLIC_KEY"],
        ENCRYPTION_KEY=SecretStr(crypto["ENCRYPTION_KEY"]),
        ENCRYPTION_KEY_ID=crypto["ENCRYPTION_KEY_ID"],
        CSRF_SECRET_KEY=SecretStr(crypto["CSRF_SECRET_KEY"]),
    )


@pytest.fixture()
def app(test_settings: Settings) -> FastAPI:
    get_settings.cache_clear()
    return create_app(settings=test_settings)


@pytest.fixture()
async def client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as async_client:
        yield async_client
