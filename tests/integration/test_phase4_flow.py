"""Live Phase 4 integration test: leave race condition, idempotency, FTS, cache/ETag, media HMAC."""

from __future__ import annotations

import asyncio
import os
import re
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


def _extract_token(body: str) -> str:
    match = re.search(r"token=([A-Za-z0-9_\-]+)", body)
    assert match is not None
    return match.group(1)


async def test_phase4_concurrency_idempotency_fts_cache_and_media() -> None:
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
    redis_url = os.getenv("TEST_REDIS_URL", "redis://localhost:6380/13")

    owner_engine = create_async_engine(owner_url)
    app_engine = create_async_engine(app_url)
    try:
        async with app_engine.connect() as conn:
            await conn.execute(text("SELECT 1 FROM leave_types LIMIT 1"))
    except Exception as exc:
        await owner_engine.dispose()
        await app_engine.dispose()
        pytest.skip(f"Live Phase 4 schema not ready (run alembic upgrade head): {exc}")

    crypto = make_test_crypto_env()
    settings = Settings(
        APP_NAME="VeltroP4Test",
        ENV="test",
        CORS_ORIGINS=["http://localhost:3000"],
        DATABASE_URL=app_url,
        DATABASE_MIGRATION_URL=owner_url,
        REDIS_URL=redis_url,
        ED25519_PRIVATE_KEY=SecretStr(crypto["ED25519_PRIVATE_KEY"]),
        ED25519_PUBLIC_KEY=crypto["ED25519_PUBLIC_KEY"],
        ENCRYPTION_KEY=SecretStr(crypto["ENCRYPTION_KEY"]),
        ENCRYPTION_KEY_ID="p4",
        CSRF_SECRET_KEY=SecretStr(crypto["CSRF_SECRET_KEY"]),
        CLOUDINARY_CLOUD_NAME="veltro-test",
        CLOUDINARY_API_KEY="test-key",
        CLOUDINARY_API_SECRET=SecretStr("super-secret-cloudinary-key-123"),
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
            # 1. Signup Owner + invite Employee
            r_own = await client.post(
                "/api/v1/auth/signup",
                json={
                    "company_name": f"Nova {tag}",
                    "full_name": "Nova Owner",
                    "email": f"owner-{tag}@nova.test",
                    "password": "Str0ngPassword!",
                },
            )
            assert r_own.status_code == 201
            cid = r_own.json()["user"]["company_id"]
            company_ids.append(cid)
            hdr_own = {"Authorization": f"Bearer {r_own.json()['access_token']}"}

            r_inv = await client.post(
                "/api/v1/invitations",
                headers=hdr_own,
                json={"email": f"emp-{tag}@nova.test", "full_name": "Dev User", "role": "employee"},
            )
            assert r_inv.status_code == 201
            r_acc = await client.post(
                "/api/v1/invitations/accept",
                json={
                    "token": _extract_token(email_sink.sent[-1].text_body),
                    "password": "DevStr0ngPassword!",
                },
            )
            assert r_acc.status_code == 201
            emp_id = r_acc.json()["user"]["id"]
            hdr_emp = {"Authorization": f"Bearer {r_acc.json()['access_token']}"}

            # 2. Create Annual leave type & allocate 3 days for employee
            r_lt = await client.post(
                "/api/v1/leave/types",
                headers=hdr_own,
                json={"name": "Annual", "default_days": 20, "is_paid": True},
            )
            assert r_lt.status_code == 201
            lt_id = r_lt.json()["id"]

            r_alloc = await client.post(
                "/api/v1/leave/balances/allocate",
                headers=hdr_own,
                json={
                    "user_id": emp_id,
                    "leave_type_id": lt_id,
                    "year": 2026,
                    "allocated_days": 3,
                },
            )
            assert r_alloc.status_code == 200
            assert r_alloc.json()["available_days"] == 3

            # 3. RACE CONDITION TEST: 2 concurrent 2-day requests against 3-day balance!
            req1 = client.post(
                "/api/v1/leave/requests",
                headers=hdr_emp,
                json={
                    "leave_type_id": lt_id,
                    "start_date": "2026-07-01",
                    "end_date": "2026-07-02",
                    "reason": "Trip A",
                },
            )
            req2 = client.post(
                "/api/v1/leave/requests",
                headers=hdr_emp,
                json={
                    "leave_type_id": lt_id,
                    "start_date": "2026-07-06",
                    "end_date": "2026-07-07",
                    "reason": "Trip B",
                },
            )
            res1, res2 = await asyncio.gather(req1, req2)
            statuses = sorted([res1.status_code, res2.status_code])
            assert statuses == [201, 409], f"Expected [201, 409], got {statuses}"
            winner = res1 if res1.status_code == 201 else res2
            winner_id = winner.json()["id"]

            # Balance must show pending=2, available=1 (never negative!)
            r_bal = await client.get("/api/v1/leave/balances/me?year=2026", headers=hdr_emp)
            assert r_bal.json()[0]["pending_days"] == 2
            assert r_bal.json()[0]["available_days"] == 1

            # 4. Idempotency-Key returns same request cleanly without double-reserving
            r_idemp_1 = await client.post(
                "/api/v1/leave/requests",
                headers={**hdr_emp, "Idempotency-Key": "key-abc-123"},
                json={
                    "leave_type_id": lt_id,
                    "start_date": "2026-07-10",
                    "end_date": "2026-07-10",
                },
            )
            r_idemp_2 = await client.post(
                "/api/v1/leave/requests",
                headers={**hdr_emp, "Idempotency-Key": "key-abc-123"},
                json={
                    "leave_type_id": lt_id,
                    "start_date": "2026-07-10",
                    "end_date": "2026-07-10",
                },
            )
            assert r_idemp_1.status_code == 201
            assert r_idemp_2.status_code == 201
            assert r_idemp_1.json()["id"] == r_idemp_2.json()["id"]

            # 5. Approve winner (pending=2 -> used=2) & verify owner cannot self-approve
            r_app = await client.post(
                f"/api/v1/leave/requests/{winner_id}/review",
                headers=hdr_own,
                json={"decision": "approved", "review_note": "Enjoy!"},
            )
            assert r_app.status_code == 200
            assert r_app.json()["status"] == "approved"

            r_own_alloc = await client.post(
                "/api/v1/leave/balances/allocate",
                headers=hdr_own,
                json={
                    "user_id": r_own.json()["user"]["id"],
                    "leave_type_id": lt_id,
                    "year": 2026,
                    "allocated_days": 5,
                },
            )
            assert r_own_alloc.status_code == 200
            r_own_req = await client.post(
                "/api/v1/leave/requests",
                headers=hdr_own,
                json={
                    "leave_type_id": lt_id,
                    "start_date": "2026-08-01",
                    "end_date": "2026-08-01",
                },
            )
            r_self_rev = await client.post(
                f"/api/v1/leave/requests/{r_own_req.json()['id']}/review",
                headers=hdr_own,
                json={"decision": "approved"},
            )
            assert r_self_rev.status_code == 403

            # 6. Announcements: Redis cache MISS -> HIT -> ETag 304 -> invalidate -> GIN FTS
            r_ann = await client.post(
                "/api/v1/announcements",
                headers=hdr_own,
                json={
                    "title": "PostgreSQL Migration Complete",
                    "body": "Row-level security and full-text search are now live across clusters.",
                    "is_pinned": True,
                },
            )
            assert r_ann.status_code == 201

            r_feed1 = await client.get("/api/v1/announcements", headers=hdr_emp)
            assert r_feed1.status_code == 200
            assert r_feed1.headers["x-cache"] == "MISS"
            etag = r_feed1.headers["etag"]

            r_feed2 = await client.get("/api/v1/announcements", headers=hdr_emp)
            assert r_feed2.headers["x-cache"] == "HIT"

            r_304 = await client.get(
                "/api/v1/announcements",
                headers={**hdr_emp, "If-None-Match": etag},
            )
            assert r_304.status_code == 304

            r_search = await client.get(
                "/api/v1/announcements/search?q=postgresql+security",
                headers=hdr_emp,
            )
            assert r_search.status_code == 200
            assert len(r_search.json()) == 1
            assert r_search.json()[0]["rank"] > 0

            # 7. Cloudinary signed direct upload + cross-tenant namespace block
            r_sig = await client.post(
                "/api/v1/media/upload-signature",
                headers=hdr_emp,
                json={"purpose": "avatar", "mime_type": "image/png", "size_bytes": 12345},
            )
            assert r_sig.status_code == 200
            sig_data = r_sig.json()
            assert sig_data["public_id"].startswith(f"veltro/{cid}/avatar/")

            r_confirm = await client.post(
                "/api/v1/media/confirm",
                headers=hdr_emp,
                json={
                    "purpose": "avatar",
                    "public_id": sig_data["public_id"],
                    "timestamp": sig_data["timestamp"],
                    "ticket_signature": sig_data["ticket_signature"],
                    "url": f"https://res.cloudinary.com/veltro-test/image/upload/v1/{sig_data['public_id']}.png",
                    "mime_type": "image/png",
                    "size_bytes": 12345,
                },
            )
            assert r_confirm.status_code == 201
            assert "/f_auto,q_auto/" in r_confirm.json()["optimized_url"]

            # Forging another company's public_id prefix -> 403
            r_spoof = await client.post(
                "/api/v1/media/confirm",
                headers=hdr_emp,
                json={
                    "purpose": "avatar",
                    "public_id": f"veltro/{uuid.uuid4()}/avatar/evil",
                    "timestamp": sig_data["timestamp"],
                    "ticket_signature": sig_data["ticket_signature"],
                    "url": "https://res.cloudinary.com/demo/image/upload/v1/evil.png",
                    "mime_type": "image/png",
                    "size_bytes": 12345,
                },
            )
            assert r_spoof.status_code == 403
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
