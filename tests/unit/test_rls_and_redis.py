"""Unit tests for PostgreSQL RLS helpers, session context, and Redis tenant keys."""

from __future__ import annotations

import uuid
from unittest.mock import AsyncMock

import pytest

from app.db.redis import global_key, tenant_key
from app.db.rls import build_disable_rls_statements, build_enable_rls_statements
from app.db.session import SET_TENANT_SQL, set_tenant_context


def test_rls_enable_ddl_is_fail_closed_and_forced() -> None:
    stmts = build_enable_rls_statements("employee_profiles")
    joined = "\n".join(stmts)

    assert "ENABLE ROW LEVEL SECURITY" in joined
    assert "FORCE ROW LEVEL SECURITY" in joined
    assert "NULLIF(current_setting('app.current_tenant_id', true), '')::uuid" in joined
    assert "USING (" in joined
    assert "WITH CHECK (" in joined


def test_rls_rejects_unsafe_sql_identifiers() -> None:
    with pytest.raises(ValueError, match="Invalid SQL identifier"):
        build_enable_rls_statements("users; DROP TABLE users;--")


def test_rls_disable_ddl() -> None:
    stmts = build_disable_rls_statements("employee_profiles")
    joined = "\n".join(stmts)
    assert "DROP POLICY IF EXISTS tenant_isolation_policy ON employee_profiles" in joined
    assert "NO FORCE ROW LEVEL SECURITY" in joined
    assert "DISABLE ROW LEVEL SECURITY" in joined


async def test_set_tenant_context_uses_transaction_local_set_config() -> None:
    session = AsyncMock()
    cid = uuid.uuid4()

    await set_tenant_context(session, cid)

    session.execute.assert_awaited_once()
    call_args = session.execute.call_args
    assert call_args.args[0] is SET_TENANT_SQL
    assert "true" in str(SET_TENANT_SQL)
    assert call_args.args[1] == {"tenant_id": str(cid)}


def test_redis_key_namespacing() -> None:
    cid = uuid.UUID("11111111-1111-1111-1111-111111111111")
    assert tenant_key(cid, "ann", "list", prefix="veltro") == (
        "veltro:t:11111111-1111-1111-1111-111111111111:ann:list"
    )
    assert global_key("rl", "login", prefix="veltro") == "veltro:g:rl:login"
    with pytest.raises(ValueError):
        tenant_key(cid)
