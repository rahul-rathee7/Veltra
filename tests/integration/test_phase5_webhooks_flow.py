"""Live Phase 5 integration test: encrypted webhook endpoints, HMAC delivery & isolation."""

from __future__ import annotations

import os
import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.config import Settings
from app.core.email import InMemoryEmailSender
from app.db.redis import close_redis, init_redis
from app.db.session import dispose_db, init_db
from app.main import create_app
from app.modules.auth.dependencies import get_email_sender
from tests.conftest import make_test_crypto_env

pytestmark = pytest.mark.integration


async def test_phase5_webhooks_encrypted_secret_hmac_and_isolation() -> None:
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
    redis_url = os.getenv("TEST_REDIS_URL", "redis://localhost:6380/12")

    owner_engine = create_async_engine(owner_url)
    app_engine = create_async_engine(app_url)
    try:
        async with app_engine.connect() as conn:
            await conn.execute(text("SELECT 1 FROM webhook_endpoints LIMIT 1"))
    except Exception as exc:
        await owner_engine.dispose()
        await app_engine.dispose()
        pytest.skip(f"Live Phase 5 schema not ready (run alembic upgrade head): {exc}")

    crypto = make_test_crypto_env()
    settings = Settings(
        APP_NAME="VeltroP5Test",
        ENV="test",
        CORS_ORIGINS=["http://localhost:3000"],
        DATABASE_URL=app_url,
        DATABASE_MIGRATION_URL=owner_url,
        REDIS_URL=redis_url,
        ED25519_PRIVATE_KEY=SecretStr(crypto["ED25519_PRIVATE_KEY"]),
        ED25519_PUBLIC_KEY=crypto["ED25519_PUBLIC_KEY"],
        ENCRYPTION_KEY=SecretStr(crypto["ENCRYPTION_KEY"]),
        ENCRYPTION_KEY_ID="p5",
        CSRF_SECRET_KEY=SecretStr(crypto["CSRF_SECRET_KEY"]),
        RATE_LIMIT_ENABLED=False,
    )
    init_db(settings)
    init_redis(settings)
    email_sink = InMemoryEmailSender()
    app = create_app(settings=settings)
    app.dependency_overrides[get_email_sender] = lambda: email_sink

    tag = uuid.uuid4().hex[:8]
    company_ids: list[str] = []

    try:
        transport = ASGITransport(app=app, raise_app_exceptions=False)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_a = await client.post(
                "/api/v1/auth/signup",
                json={
                    "company_name": f"Omega {tag}",
                    "full_name": "Omega Owner",
                    "email": f"owner-a-{tag}@omega.test",
                    "password": "Str0ngPassword!",
                },
            )
            assert r_a.status_code == 201
            cid_a = r_a.json()["user"]["company_id"]
            company_ids.append(cid_a)
            hdr_a = {"Authorization": f"Bearer {r_a.json()['access_token']}"}

            r_b = await client.post(
                "/api/v1/auth/signup",
                json={
                    "company_name": f"Zeta {tag}",
                    "full_name": "Zeta Owner",
                    "email": f"owner-b-{tag}@zeta.test",
                    "password": "Str0ngPassword!",
                },
            )
            assert r_b.status_code == 201
            cid_b = r_b.json()["user"]["company_id"]
            company_ids.append(cid_b)
            hdr_b = {"Authorization": f"Bearer {r_b.json()['access_token']}"}

            # 1. Create webhook endpoint — plaintext signing_secret returned ONCE
            r_wh = await client.post(
                "/api/v1/webhooks",
                headers=hdr_a,
                json={
                    "url": "https://example.com/hooks/veltro",
                    "events": ["leave.requested", "leave.approved"],
                },
            )
            assert r_wh.status_code == 201
            ep_id = r_wh.json()["id"]
            plain_secret = r_wh.json()["signing_secret"]
            assert plain_secret.startswith("whsec_")

            # List NEVER returns signing_secret
            r_list = await client.get("/api/v1/webhooks", headers=hdr_a)
            assert r_list.status_code == 200
            assert "signing_secret" not in r_list.json()[0]

            # Verify stored secret in DB is AES-256-GCM encrypted (not plaintext)
            async with owner_engine.begin() as conn:
                await conn.execute(
                    text("SELECT set_config('app.current_tenant_id', :cid, true)"),
                    {"cid": cid_a},
                )
                row = (
                    await conn.execute(
                        text("SELECT secret_enc FROM webhook_endpoints WHERE id = :id"),
                        {"id": uuid.UUID(ep_id)},
                    )
                ).first()
                assert row is not None
                assert row[0].startswith("p5:")
                assert plain_secret not in row[0]

            # 2. Cross-tenant isolation: Company B cannot see or delete Company A's webhook
            assert (await client.get("/api/v1/webhooks", headers=hdr_b)).json() == []
            assert (
                await client.delete(f"/api/v1/webhooks/{ep_id}", headers=hdr_b)
            ).status_code == 404

            # 3. Queue HMAC-SHA256 signed test delivery & verify delivery log
            r_test = await client.post(f"/api/v1/webhooks/{ep_id}/test", headers=hdr_a)
            assert r_test.status_code == 202
            assert r_test.json()["signature"].startswith("v1=")
            assert r_test.json()["status"] == "pending"

            r_dels = await client.get("/api/v1/webhooks/deliveries", headers=hdr_a)
            assert r_dels.status_code == 200
            assert len(r_dels.json()["items"]) == 1
    finally:
        await close_redis()
        await dispose_db()
        if company_ids:
            async with owner_engine.begin() as conn:
                for c in company_ids:
                    await conn.execute(
                        text("SELECT set_config('app.current_tenant_id', :cid, true)"),
                        {"cid": c},
                    )
                    await conn.execute(
                        text("DELETE FROM audit_logs WHERE company_id = :cid"),
                        {"cid": uuid.UUID(c)},
                    )
                    await conn.execute(
                        text("DELETE FROM companies WHERE id = :cid"),
                        {"cid": uuid.UUID(c)},
                    )
        await owner_engine.dispose()
        await app_engine.dispose()
