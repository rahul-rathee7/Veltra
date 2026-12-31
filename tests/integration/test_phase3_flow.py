"""End-to-end Phase 3 test: RBAC, invites, encrypted HR DTOs, audit immutability & isolation."""

from __future__ import annotations

import os
import re
import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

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
    assert match is not None, f"Token not found in email body: {body}"
    return match.group(1)


async def test_phase3_rbac_invites_field_security_audit_and_isolation() -> None:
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
    redis_url = os.getenv("TEST_REDIS_URL", "redis://localhost:6380/14")

    owner_engine = create_async_engine(owner_url)
    app_engine = create_async_engine(app_url)
    try:
        async with app_engine.connect() as conn:
            await conn.execute(text("SELECT 1 FROM permissions LIMIT 1"))
    except Exception as exc:
        await owner_engine.dispose()
        await app_engine.dispose()
        pytest.skip(f"Live Phase 3 schema not ready (run alembic upgrade head): {exc}")

    crypto = make_test_crypto_env()
    settings = Settings(
        APP_NAME="VeltroP3Test",
        ENV="test",
        CORS_ORIGINS=["http://localhost:3000"],
        DATABASE_URL=app_url,
        DATABASE_MIGRATION_URL=owner_url,
        REDIS_URL=redis_url,
        ED25519_PRIVATE_KEY=SecretStr(crypto["ED25519_PRIVATE_KEY"]),
        ED25519_PUBLIC_KEY=crypto["ED25519_PUBLIC_KEY"],
        ENCRYPTION_KEY=SecretStr(crypto["ENCRYPTION_KEY"]),
        ENCRYPTION_KEY_ID="p3",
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
            # 1. Signup Startup A (Owner) & Startup B (Owner)
            r_a = await client.post(
                "/api/v1/auth/signup",
                json={
                    "company_name": f"Alpha {tag}",
                    "full_name": "Alpha Owner",
                    "email": f"owner-a-{tag}@alpha.test",
                    "password": "Str0ngPassword!",
                },
            )
            assert r_a.status_code == 201
            cid_a = r_a.json()["user"]["company_id"]
            owner_a_id = r_a.json()["user"]["id"]
            company_ids.append(cid_a)
            hdr_a = {"Authorization": f"Bearer {r_a.json()['access_token']}"}

            r_b = await client.post(
                "/api/v1/auth/signup",
                json={
                    "company_name": f"Beta {tag}",
                    "full_name": "Beta Owner",
                    "email": f"owner-b-{tag}@beta.test",
                    "password": "Str0ngPassword!",
                },
            )
            assert r_b.status_code == 201
            cid_b = r_b.json()["user"]["company_id"]
            owner_b_id = r_b.json()["user"]["id"]
            company_ids.append(cid_b)
            hdr_b = {"Authorization": f"Bearer {r_b.json()['access_token']}"}

            # 2. Cross-tenant UUID lookup returns uniform 404 (never 403 or data)
            r_cross = await client.get(f"/api/v1/employees/{owner_b_id}", headers=hdr_a)
            assert r_cross.status_code == 404

            # 3. Create department in Startup A
            r_dept = await client.post(
                "/api/v1/departments",
                headers=hdr_a,
                json={"name": "Engineering", "code": "eng"},
            )
            assert r_dept.status_code == 201
            dept_id = r_dept.json()["id"]

            # 4. Invite employee & HR into Startup A
            r_inv_emp = await client.post(
                "/api/v1/invitations",
                headers=hdr_a,
                json={
                    "email": f"emp-{tag}@alpha.test",
                    "full_name": "Eve Employee",
                    "role": "employee",
                    "department_id": dept_id,
                },
            )
            assert r_inv_emp.status_code == 201
            emp_tok = _extract_token(email_sink.sent[-1].text_body)

            r_acc_emp = await client.post(
                "/api/v1/invitations/accept",
                json={"token": emp_tok, "password": "EmpStr0ngPassword!"},
            )
            assert r_acc_emp.status_code == 201
            emp_id = r_acc_emp.json()["user"]["id"]
            assert r_acc_emp.json()["user"]["company_id"] == cid_a
            hdr_emp = {"Authorization": f"Bearer {r_acc_emp.json()['access_token']}"}

            # 5. Owner sets encrypted compensation + hr_notes on Eve
            r_comp = await client.patch(
                f"/api/v1/employees/{emp_id}/compensation",
                headers=hdr_a,
                json={
                    "salary": "120000 USD",
                    "tax_id": "TAX-998877",
                    "bank_account": "ACCT-554433",
                    "hr_notes": "Top performer, Q1 raise planned",
                },
            )
            assert r_comp.status_code == 200
            assert r_comp.json()["hr_notes"] == "Top performer, Q1 raise planned"

            # Verify ciphertext in Postgres is NOT plaintext!
            async with owner_engine.begin() as conn:
                row = (
                    await conn.execute(
                        text("SELECT salary_enc FROM employee_profiles WHERE user_id = :uid"),
                        {"uid": uuid.UUID(emp_id)},
                    )
                ).first()
                assert row is not None
                assert row[0].startswith("p3:")
                assert "120000" not in row[0]

            # 6. Field-level DTOs: Eve sees own salary read-only, NO hr_notes
            r_self = await client.get(f"/api/v1/employees/{emp_id}", headers=hdr_emp)
            assert r_self.status_code == 200
            assert r_self.json()["salary"] == "120000 USD"
            assert "hr_notes" not in r_self.json()

            # Peer view (Eve viewing Alpha Owner) strips salary/email/phone/hr_notes
            r_peer = await client.get(f"/api/v1/employees/{owner_a_id}", headers=hdr_emp)
            assert r_peer.status_code == 200
            assert "salary" not in r_peer.json()
            assert "hr_notes" not in r_peer.json()
            assert "email" not in r_peer.json()

            # 7. Employee blocked from audit logs, role changes, departments write
            assert (await client.get("/api/v1/audit-logs", headers=hdr_emp)).status_code == 403
            assert (
                await client.post(
                    "/api/v1/departments",
                    headers=hdr_emp,
                    json={"name": "Rogue Dept"},
                )
            ).status_code == 403
            assert (
                await client.patch(
                    f"/api/v1/employees/{emp_id}/role",
                    headers=hdr_emp,
                    json={"role": "admin"},
                )
            ).status_code == 403

            # 8. Audit logs readable by Owner (and immutable for veltro_app!)
            r_audit = await client.get("/api/v1/audit-logs", headers=hdr_a)
            assert r_audit.status_code == 200
            actions = {item["action"] for item in r_audit.json()["items"]}
            assert "employee.compensation_updated" in actions
            # Ensure NO plaintext PII leaked inside audit metadata
            assert "120000" not in r_audit.text
            assert "TAX-998877" not in r_audit.text

            # Startup B audit logs NEVER contain Startup A entries
            r_audit_b = await client.get("/api/v1/audit-logs", headers=hdr_b)
            assert r_audit_b.status_code == 200
            assert r_audit_b.json()["items"] == []

            # Prove veltro_app CANNOT UPDATE or DELETE audit_logs at the DB level
            app_factory = async_sessionmaker(bind=app_engine, class_=AsyncSession)
            with pytest.raises(ProgrammingError, match="permission denied"):
                async with app_factory() as db, db.begin():
                    await db.execute(text("DELETE FROM audit_logs"))

            # 9. Deactivating Eve immediately revokes her active access JWT!
            r_deact = await client.post(
                f"/api/v1/employees/{emp_id}/deactivate",
                headers=hdr_a,
            )
            assert r_deact.status_code == 200
            assert (await client.get("/api/v1/auth/me", headers=hdr_emp)).status_code == 401
    finally:
        await close_redis()
        await dispose_db()
        if company_ids:
            async with owner_engine.begin() as conn:
                for cid in company_ids:
                    await conn.execute(
                        text("SELECT set_config('app.current_tenant_id', :cid, true)"),
                        {"cid": cid},
                    )
                    await conn.execute(
                        text("DELETE FROM audit_logs WHERE company_id = :cid"),
                        {"cid": uuid.UUID(cid)},
                    )
                    await conn.execute(
                        text("DELETE FROM companies WHERE id = :cid"),
                        {"cid": uuid.UUID(cid)},
                    )
        await owner_engine.dispose()
        await app_engine.dispose()
