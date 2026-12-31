"""Reusable Alembic helpers for fail-closed PostgreSQL Row-Level Security (RLS)."""

from __future__ import annotations

import re

from alembic import op

_IDENTIFIER_RE = re.compile(r"^[a-z_][a-z0-9_]*$")
POLICY_NAME = "tenant_isolation_policy"


def _validate_identifier(name: str) -> str:
    if not _IDENTIFIER_RE.fullmatch(name):
        raise ValueError(f"Invalid SQL identifier: {name!r}")
    return name


def build_enable_rls_statements(table_name: str, tenant_column: str = "company_id") -> list[str]:
    """Return DDL statements enforcing fail-closed RLS on a tenant-owned table."""
    tbl = _validate_identifier(table_name)
    col = _validate_identifier(tenant_column)
    expr = f"{col} = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid"
    return [
        f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;",
        f"ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY;",
        f"DROP POLICY IF EXISTS {POLICY_NAME} ON {tbl};",
        f"CREATE POLICY {POLICY_NAME} ON {tbl} USING ({expr}) WITH CHECK ({expr});",
    ]


def build_disable_rls_statements(table_name: str) -> list[str]:
    """Return DDL statements removing tenant RLS policy from a table."""
    tbl = _validate_identifier(table_name)
    return [
        f"DROP POLICY IF EXISTS {POLICY_NAME} ON {tbl};",
        f"ALTER TABLE {tbl} NO FORCE ROW LEVEL SECURITY;",
        f"ALTER TABLE {tbl} DISABLE ROW LEVEL SECURITY;",
    ]


def enable_tenant_rls(table_name: str, tenant_column: str = "company_id") -> None:
    """Apply fail-closed tenant isolation RLS policy in an Alembic upgrade()."""
    for statement in build_enable_rls_statements(table_name, tenant_column=tenant_column):
        op.execute(statement)


def disable_tenant_rls(table_name: str) -> None:
    """Remove fail-closed tenant isolation RLS policy in an Alembic downgrade()."""
    for statement in build_disable_rls_statements(table_name):
        op.execute(statement)
