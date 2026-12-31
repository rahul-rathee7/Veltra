"""Live PostgreSQL 16 RLS fail-closed verification (runs when Postgres is available)."""

from __future__ import annotations

import os
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.rls import build_enable_rls_statements
from app.db.session import set_tenant_context

pytestmark = pytest.mark.integration


async def test_postgres_rls_fail_closed_and_tenant_isolation() -> None:
    """Verify real Postgres enforces RLS for veltro_app even with NO WHERE clause."""
    owner_url = os.getenv(
        "TEST_OWNER_DATABASE_URL",
        os.getenv(
            "DATABASE_MIGRATION_URL",
            "postgresql+asyncpg://veltro_owner:veltro_owner_dev@localhost:5433/veltro",
        ),
    )
    app_url = os.getenv(
        "TEST_APP_DATABASE_URL",
        os.getenv(
            "DATABASE_URL",
            "postgresql+asyncpg://veltro_app:veltro_app_dev@localhost:5433/veltro",
        ),
    )

    owner_engine = create_async_engine(owner_url)
    app_engine = create_async_engine(app_url)
    table_name = f"_rls_smoke_{uuid.uuid4().hex[:8]}"

    try:
        async with owner_engine.begin() as conn:
            await conn.execute(text("SELECT 1"))
    except Exception as exc:
        await owner_engine.dispose()
        await app_engine.dispose()
        pytest.skip(f"Live PostgreSQL not reachable: {exc}")

    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()

    try:
        async with owner_engine.begin() as conn:
            await conn.execute(
                text(
                    f"CREATE TABLE {table_name} ("
                    "id uuid PRIMARY KEY, "
                    "company_id uuid NOT NULL, "
                    "label text NOT NULL)"
                )
            )
            for ddl in build_enable_rls_statements(table_name):
                await conn.execute(text(ddl))

        app_factory = async_sessionmaker(
            bind=app_engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )

        # 0. Seed via tenant-scoped inserts (proves FORCE RLS applies even to writes)
        async with app_factory() as session, session.begin():
            await set_tenant_context(session, tenant_a)
            await session.execute(
                text(
                    f"INSERT INTO {table_name} (id, company_id, label) "  # noqa: S608
                    "VALUES (:id, :cid, 'A-row')"
                ),
                {"id": uuid.uuid4(), "cid": tenant_a},
            )
        async with app_factory() as session, session.begin():
            await set_tenant_context(session, tenant_b)
            await session.execute(
                text(
                    f"INSERT INTO {table_name} (id, company_id, label) "  # noqa: S608
                    "VALUES (:id, :cid, 'B-row')"
                ),
                {"id": uuid.uuid4(), "cid": tenant_b},
            )

        # 1. Fail-closed: no tenant set -> ZERO rows returned even without WHERE clause
        async with app_factory() as session, session.begin():
            stmt = text(f"SELECT label FROM {table_name}")  # noqa: S608
            rows = (await session.execute(stmt)).scalars().all()
            assert rows == []

        # 2. Tenant A sees only Tenant A rows even without WHERE clause
        async with app_factory() as session, session.begin():
            await set_tenant_context(session, tenant_a)
            stmt = text(f"SELECT label FROM {table_name}")  # noqa: S608
            rows = (await session.execute(stmt)).scalars().all()
            assert rows == ["A-row"]

        # 3. Tenant B sees only Tenant B rows; pooled connection does NOT leak Tenant A
        async with app_factory() as session, session.begin():
            await set_tenant_context(session, tenant_b)
            stmt = text(f"SELECT label FROM {table_name}")  # noqa: S608
            rows = (await session.execute(stmt)).scalars().all()
            assert rows == ["B-row"]

        # 4. Subsequent transaction without tenant context is fail-closed again
        async with app_factory() as session, session.begin():
            stmt = text(f"SELECT label FROM {table_name}")  # noqa: S608
            rows = (await session.execute(stmt)).scalars().all()
            assert rows == []

        # 5. Cross-tenant INSERT is blocked by RLS WITH CHECK
        with pytest.raises(ProgrammingError, match="row-level security policy"):
            async with app_factory() as session, session.begin():
                await set_tenant_context(session, tenant_a)
                await session.execute(
                    text(
                        f"INSERT INTO {table_name} (id, company_id, label) "  # noqa: S608
                        "VALUES (:id, :cid, 'spoofed')"
                    ),
                    {"id": uuid.uuid4(), "cid": tenant_b},
                )
    finally:
        async with owner_engine.begin() as conn:
            await conn.execute(text(f"DROP TABLE IF EXISTS {table_name}"))
        await owner_engine.dispose()
        await app_engine.dispose()
