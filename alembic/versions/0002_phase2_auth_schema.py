"""Phase 2 auth schema: companies, roles (seeded), users, refresh_sessions, recovery_codes, email_tokens.

Enforces composite FKs, partial indexes, fail-closed RLS, and narrow exact-match pre-auth lookup policies.

Revision ID: 0002_phase2_auth_schema
Revises: 0001_phase1_init
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.db.rls import disable_tenant_rls, enable_tenant_rls

revision: str = "0002_phase2_auth_schema"
down_revision: str | None = "0001_phase1_init"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


_SEED_ROLES = [
    ("11111111-0000-4000-8000-000000000005", "owner", 5, "Company founder with full ownership"),
    ("11111111-0000-4000-8000-000000000004", "admin", 4, "Platform administrator for tenant"),
    ("11111111-0000-4000-8000-000000000003", "hr", 3, "Human resources & employee records"),
    ("11111111-0000-4000-8000-000000000002", "manager", 2, "Team manager & direct-report leaves"),
    ("11111111-0000-4000-8000-000000000001", "employee", 1, "Standard company member"),
]


def upgrade() -> None:
    # 1. companies (tenant root)
    op.create_table(
        "companies",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("slug", sa.String(length=120), nullable=False),
        sa.Column("status", sa.String(length=24), server_default="active", nullable=False),
        sa.Column("logo_url", sa.String(length=512), nullable=True),
        sa.Column("logo_public_id", sa.String(length=255), nullable=True),
        sa.Column(
            "settings",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_companies"),
        sa.UniqueConstraint("slug", name="uq_companies_slug"),
    )
    op.create_index("ix_companies_slug", "companies", ["slug"], unique=False)

    # 2. roles (global seeded lookup table — read-only for runtime app role)
    op.create_table(
        "roles",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=32), nullable=False),
        sa.Column("rank", sa.Integer(), nullable=False),
        sa.Column("description", sa.String(length=200), server_default="", nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_roles"),
        sa.UniqueConstraint("name", name="uq_roles_name"),
        sa.UniqueConstraint("rank", name="uq_roles_rank"),
    )
    roles_tbl = sa.table(
        "roles",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("name", sa.String),
        sa.column("rank", sa.Integer),
        sa.column("description", sa.String),
    )
    op.bulk_insert(
        roles_tbl,
        [
            {"id": rid, "name": name, "rank": rank, "description": desc}
            for rid, name, rank, desc in _SEED_ROLES
        ],
    )
    op.execute("REVOKE INSERT, UPDATE, DELETE ON TABLE roles FROM veltro_app;")

    # 3. users [RLS + global UNIQUE email + composite FK target (company_id, id)]
    op.create_table(
        "users",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("company_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("full_name", sa.String(length=120), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("role_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("totp_secret_enc", sa.String(length=512), nullable=True),
        sa.Column("totp_enabled", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("totp_last_step", sa.BigInteger(), nullable=True),
        sa.Column(
            "failed_login_attempts",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["company_id"],
            ["companies.id"],
            name="fk_users_company_id_companies",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["role_id"],
            ["roles.id"],
            name="fk_users_role_id_roles",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_users"),
        sa.UniqueConstraint("company_id", "id", name="uq_users_company_id_id"),
        sa.UniqueConstraint("email", name="uq_users_email"),
    )
    op.create_index("ix_users_company_id", "users", ["company_id"], unique=False)
    enable_tenant_rls("users")
    # Narrow pre-auth SELECT policy: exposes AT MOST the single row matching exact lowercased email
    op.execute(
        """
        CREATE POLICY auth_email_lookup_policy ON users FOR SELECT
          USING (
            current_setting('app.lookup_email', true) IS NOT NULL
            AND current_setting('app.lookup_email', true) <> ''
            AND email = lower(current_setting('app.lookup_email', true))
          );
        """
    )

    # 4. refresh_sessions [RLS + composite FK + partial index for active family]
    op.create_table(
        "refresh_sessions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("company_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("family_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("user_agent", sa.String(length=512), nullable=True),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "last_used_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("replaced_by_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["company_id", "user_id"],
            ["users.company_id", "users.id"],
            name="fk_refresh_sessions_company_user_users",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["replaced_by_id"],
            ["refresh_sessions.id"],
            name="fk_refresh_sessions_replaced_by_id_refresh_sessions",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_refresh_sessions"),
        sa.UniqueConstraint("token_hash", name="uq_refresh_sessions_token_hash"),
    )
    op.create_index("ix_refresh_sessions_company_id", "refresh_sessions", ["company_id"])
    op.create_index("ix_refresh_sessions_user_id", "refresh_sessions", ["user_id"])
    op.create_index("ix_refresh_sessions_family_id", "refresh_sessions", ["family_id"])
    op.create_index(
        "ix_refresh_sessions_active_family",
        "refresh_sessions",
        ["family_id"],
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    enable_tenant_rls("refresh_sessions")
    op.execute(
        """
        CREATE POLICY auth_refresh_lookup_policy ON refresh_sessions FOR SELECT
          USING (
            current_setting('app.lookup_token_hash', true) IS NOT NULL
            AND current_setting('app.lookup_token_hash', true) <> ''
            AND token_hash = current_setting('app.lookup_token_hash', true)
          );
        """
    )

    # 5. recovery_codes [RLS + composite FK + partial index]
    op.create_table(
        "recovery_codes",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("company_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["company_id", "user_id"],
            ["users.company_id", "users.id"],
            name="fk_recovery_codes_company_user_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_recovery_codes"),
    )
    op.create_index("ix_recovery_codes_company_id", "recovery_codes", ["company_id"])
    op.create_index(
        "ix_recovery_codes_unused",
        "recovery_codes",
        ["company_id", "user_id"],
        postgresql_where=sa.text("used_at IS NULL"),
    )
    enable_tenant_rls("recovery_codes")

    # 6. email_tokens [RLS + composite FK + exact-hash pre-auth lookup policy]
    op.create_table(
        "email_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("company_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "purpose IN ('verify_email', 'reset_password')",
            name="ck_email_tokens_valid_purpose",
        ),
        sa.ForeignKeyConstraint(
            ["company_id", "user_id"],
            ["users.company_id", "users.id"],
            name="fk_email_tokens_company_user_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_email_tokens"),
        sa.UniqueConstraint("token_hash", name="uq_email_tokens_token_hash"),
    )
    op.create_index("ix_email_tokens_company_id", "email_tokens", ["company_id"])
    op.create_index("ix_email_tokens_user_id", "email_tokens", ["user_id"])
    enable_tenant_rls("email_tokens")
    op.execute(
        """
        CREATE POLICY auth_email_token_lookup_policy ON email_tokens FOR SELECT
          USING (
            current_setting('app.lookup_email_token_hash', true) IS NOT NULL
            AND current_setting('app.lookup_email_token_hash', true) <> ''
            AND token_hash = current_setting('app.lookup_email_token_hash', true)
          );
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS auth_email_token_lookup_policy ON email_tokens;")
    disable_tenant_rls("email_tokens")
    op.drop_table("email_tokens")

    disable_tenant_rls("recovery_codes")
    op.drop_table("recovery_codes")

    op.execute("DROP POLICY IF EXISTS auth_refresh_lookup_policy ON refresh_sessions;")
    disable_tenant_rls("refresh_sessions")
    op.drop_table("refresh_sessions")

    op.execute("DROP POLICY IF EXISTS auth_email_lookup_policy ON users;")
    disable_tenant_rls("users")
    op.drop_table("users")

    op.drop_table("roles")
    op.drop_table("companies")
