"""End-to-end Phase 2 auth integration test against live PostgreSQL 16 (w/ RLS) + Redis 7."""

from __future__ import annotations

import os
import re
import uuid

import pyotp
import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import Settings
from app.core.email import InMemoryEmailSender
from app.core.security import FieldCipher, PasswordService, TokenSigner
from app.main import create_app
from app.modules.auth.dependencies import (
    get_email_sender,
    get_optional_redis,
)
from app.modules.auth.repository import AuthRepository
from app.modules.auth.router import get_auth_service
from app.modules.auth.service import AuthService
from tests.conftest import make_test_crypto_env

pytestmark = pytest.mark.integration


def _extract_token(body: str) -> str:
    match = re.search(r"token=([A-Za-z0-9_\-]+)", body)
    assert match is not None, f"Token not found in email body: {body}"
    return match.group(1)


async def test_full_auth_2fa_rotation_reuse_lockout_and_isolation() -> None:
    app_url = os.getenv(
        "TEST_APP_DATABASE_URL",
        os.getenv(
            "DATABASE_URL",
            "postgresql+asyncpg://veltro_app:veltro_app_dev@localhost:5433/veltro",
        ),
    )
    owner_url = os.getenv(
        "TEST_OWNER_DATABASE_URL",
        os.getenv(
            "DATABASE_MIGRATION_URL",
            "postgresql+asyncpg://veltro_owner:veltro_owner_dev@localhost:5433/veltro",
        ),
    )
    redis_url = os.getenv("TEST_REDIS_URL", "redis://localhost:6380/15")

    app_engine = create_async_engine(app_url)
    owner_engine = create_async_engine(owner_url)
    redis_client = Redis.from_url(redis_url, encoding="utf-8", decode_responses=True)

    try:
        async with app_engine.connect() as conn:
            await conn.execute(text("SELECT 1 FROM roles LIMIT 1"))
        await redis_client.ping()
    except Exception as exc:
        await app_engine.dispose()
        await owner_engine.dispose()
        await redis_client.aclose()
        pytest.skip(f"Live Phase 2 infra not ready (run alembic upgrade head): {exc}")

    crypto = make_test_crypto_env()
    settings = Settings(
        APP_NAME="VeltroIntTest",
        ENV="test",
        CORS_ORIGINS=["http://localhost:3000"],
        DATABASE_URL=app_url,
        DATABASE_MIGRATION_URL=owner_url,
        REDIS_URL=redis_url,
        ED25519_PRIVATE_KEY=SecretStr(crypto["ED25519_PRIVATE_KEY"]),
        ED25519_PUBLIC_KEY=crypto["ED25519_PUBLIC_KEY"],
        ENCRYPTION_KEY=SecretStr(crypto["ENCRYPTION_KEY"]),
        ENCRYPTION_KEY_ID="it1",
        CSRF_SECRET_KEY=SecretStr(crypto["CSRF_SECRET_KEY"]),
        LOGIN_MAX_ATTEMPTS=3,
        LOGIN_LOCKOUT_SECONDS=60,
        RATE_LIMIT_ENABLED=False,  # tested explicitly in unit tests; don't trip during full flow
    )
    session_factory = async_sessionmaker(
        bind=app_engine,
        class_=AsyncSession,
        autoflush=False,
        expire_on_commit=False,
    )
    email_sink = InMemoryEmailSender()
    passwords = PasswordService()
    signer = TokenSigner.from_settings(settings)
    cipher = FieldCipher.from_settings(settings)

    app: FastAPI = create_app(settings=settings)
    app.dependency_overrides[get_email_sender] = lambda: email_sink
    app.dependency_overrides[get_optional_redis] = lambda: redis_client
    app.dependency_overrides[get_auth_service] = lambda: AuthService(
        settings=settings,
        session_factory=session_factory,
        repo=AuthRepository(),
        passwords=passwords,
        tokens=signer,
        cipher=cipher,
        email_sender=email_sink,
        redis_client=redis_client,
    )

    tag = uuid.uuid4().hex[:8]
    email_a = f"alice-{tag}@startup-a.test"
    email_b = f"bob-{tag}@startup-b.test"
    company_ids: list[str] = []

    try:
        transport = ASGITransport(app=app, raise_app_exceptions=False)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. Signup Startup A
            r = await client.post(
                "/api/v1/auth/signup",
                json={
                    "company_name": f"Startup A {tag}",
                    "full_name": "Alice Founder",
                    "email": email_a,
                    "password": "Str0ngPassword!",
                },
            )
            assert r.status_code == 201, r.text
            data_a = r.json()
            assert data_a["user"]["role"] == "owner"
            assert data_a["user"]["email_verified"] is False
            company_ids.append(data_a["user"]["company_id"])
            access_a = data_a["access_token"]
            refresh_1 = client.cookies.get(settings.REFRESH_COOKIE_NAME)
            csrf_1 = client.cookies.get(settings.CSRF_COOKIE_NAME)
            assert refresh_1 and csrf_1

            # 2. Global UNIQUE email rejects signing up second startup with same email
            r_dup = await client.post(
                "/api/v1/auth/signup",
                json={
                    "company_name": f"Startup Dup {tag}",
                    "full_name": "Alice Again",
                    "email": email_a.upper(),
                    "password": "Str0ngPassword!",
                },
            )
            assert r_dup.status_code == 409

            # 3. Verify email using captured verification link
            verify_tok = _extract_token(email_sink.sent[-1].text_body)
            r_ver = await client.post("/api/v1/auth/verify-email", json={"token": verify_tok})
            assert r_ver.status_code == 200
            r_me = await client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {access_a}"},
            )
            assert r_me.status_code == 200
            assert r_me.json()["email_verified"] is True

            # 4. Refresh requires CSRF header
            r_no_csrf = await client.post("/api/v1/auth/refresh")
            assert r_no_csrf.status_code == 403

            # 5. Valid refresh rotation mints new refresh cookie
            r_ref = await client.post(
                "/api/v1/auth/refresh",
                headers={"X-CSRF-Token": csrf_1},
            )
            assert r_ref.status_code == 200, r_ref.text
            refresh_2 = client.cookies.get(settings.REFRESH_COOKIE_NAME)
            csrf_2 = client.cookies.get(settings.CSRF_COOKIE_NAME)
            assert refresh_2 and refresh_2 != refresh_1
            assert csrf_2

            # 6. REUSE DETECTION: replaying old refresh_1 revokes ENTIRE family!
            r_reuse = await client.post(
                "/api/v1/auth/refresh",
                headers={"X-CSRF-Token": csrf_2},
                cookies={
                    settings.REFRESH_COOKIE_NAME: refresh_1,
                    settings.CSRF_COOKIE_NAME: csrf_2,
                },
            )
            assert r_reuse.status_code == 401
            assert r_reuse.json()["type"].endswith("/token-reuse-detected")

            # Subsequent refresh with the legitimate refresh_2 must ALSO fail now!
            r_after = await client.post(
                "/api/v1/auth/refresh",
                headers={"X-CSRF-Token": csrf_2},
                cookies={
                    settings.REFRESH_COOKIE_NAME: refresh_2,
                    settings.CSRF_COOKIE_NAME: csrf_2,
                },
            )
            assert r_after.status_code == 401

            # 7. Signup Startup B & prove brute-force lockout (LOGIN_MAX_ATTEMPTS=3)
            r_b = await client.post(
                "/api/v1/auth/signup",
                json={
                    "company_name": f"Startup B {tag}",
                    "full_name": "Bob Founder",
                    "email": email_b,
                    "password": "BobStr0ngPassword!",
                },
            )
            assert r_b.status_code == 201
            company_ids.append(r_b.json()["user"]["company_id"])

            for _ in range(3):
                bad = await client.post(
                    "/api/v1/auth/login",
                    json={"email": email_b, "password": "WrongPassword1!"},
                )
                assert bad.status_code == 401
            locked = await client.post(
                "/api/v1/auth/login",
                json={"email": email_b, "password": "BobStr0ngPassword!"},
            )
            assert locked.status_code == 401
            assert locked.json()["type"].endswith("/account-locked")

            # 8. Login Alice -> enable TOTP 2FA -> verify anti-replay & backup code
            r_login = await client.post(
                "/api/v1/auth/login",
                json={"email": email_a, "password": "Str0ngPassword!"},
            )
            assert r_login.status_code == 200
            tok_a = r_login.json()["access_token"]
            hdr_a = {"Authorization": f"Bearer {tok_a}"}

            r_setup = await client.post("/api/v1/auth/2fa/setup", headers=hdr_a)
            assert r_setup.status_code == 200
            totp_secret = r_setup.json()["secret"]
            assert r_setup.json()["qr_code_svg"].startswith("data:image/svg+xml;base64,")

            totp = pyotp.TOTP(totp_secret)
            r_enable = await client.post(
                "/api/v1/auth/2fa/enable",
                headers=hdr_a,
                json={"code": totp.now()},
            )
            assert r_enable.status_code == 200
            backup_codes = r_enable.json()["backup_codes"]
            assert len(backup_codes) == 8

            # Login now requires MFA challenge
            r_mfa_start = await client.post(
                "/api/v1/auth/login",
                json={"email": email_a, "password": "Str0ngPassword!"},
            )
            assert r_mfa_start.status_code == 200
            assert r_mfa_start.json()["mfa_required"] is True
            mfa_tok = r_mfa_start.json()["mfa_token"]

            # Replaying the exact same TOTP step used at enable is rejected
            r_replay_totp = await client.post(
                "/api/v1/auth/2fa/verify",
                json={"mfa_token": mfa_tok, "code": totp.now()},
            )
            assert r_replay_totp.status_code == 401

            # Backup code works ONCE...
            r_bk_ok = await client.post(
                "/api/v1/auth/2fa/verify",
                json={"mfa_token": mfa_tok, "code": backup_codes[0]},
            )
            assert r_bk_ok.status_code == 200
            new_tok_a = r_bk_ok.json()["access_token"]

            # ...and fails the second time!
            r_bk_reuse = await client.post(
                "/api/v1/auth/2fa/verify",
                json={"mfa_token": mfa_tok, "code": backup_codes[0]},
            )
            assert r_bk_reuse.status_code == 401

            # 9. Active sessions list + forgot/reset password revokes all sessions
            r_sessions = await client.get(
                "/api/v1/auth/sessions",
                headers={"Authorization": f"Bearer {new_tok_a}"},
            )
            assert r_sessions.status_code == 200
            assert len(r_sessions.json()) >= 1

            r_forgot = await client.post("/api/v1/auth/forgot-password", json={"email": email_a})
            assert r_forgot.status_code == 200
            reset_tok = _extract_token(email_sink.sent[-1].text_body)
            r_reset = await client.post(
                "/api/v1/auth/reset-password",
                json={"token": reset_tok, "new_password": "NewStr0ngPassword!"},
            )
            assert r_reset.status_code == 200

            # Previously valid access token is immediately rejected via Redis revocation cache
            r_revoked = await client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {new_tok_a}"},
            )
            assert r_revoked.status_code == 401

            # Forgot password for nonexistent email still returns generic 200
            r_missing = await client.post(
                "/api/v1/auth/forgot-password",
                json={"email": f"nobody-{tag}@example.com"},
            )
            assert r_missing.status_code == 200
    finally:
        # Clean up test companies (cascades users, sessions, recovery_codes, email_tokens)
        if company_ids:
            async with owner_engine.begin() as conn:
                for cid in company_ids:
                    await conn.execute(
                        text("DELETE FROM companies WHERE id = :cid"),
                        {"cid": uuid.UUID(cid)},
                    )
        await app_engine.dispose()
        await owner_engine.dispose()
        await redis_client.aclose()
