"""Phase 4 schema: leave_types, leave_balances, leave_requests, announcements (GIN FTS), media_files.

Revision ID: 0004_phase4_leave_content_media
Revises: 0003_phase3_rbac_employees_audit
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.db.rls import disable_tenant_rls, enable_tenant_rls

revision: str = "0004_phase4_leave_content_media"
down_revision: str | None = "0003_phase3_rbac_employees_audit"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. leave_types [RLS]
    op.create_table(
        "leave_types",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("company_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("default_days", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("is_paid", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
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
        sa.CheckConstraint("default_days >= 0", name="ck_leave_types_default_days_nonneg"),
        sa.PrimaryKeyConstraint("id", name="pk_leave_types"),
        sa.UniqueConstraint("company_id", "id", name="uq_leave_types_company_id_id"),
    )
    op.create_index("ix_leave_types_company_id", "leave_types", ["company_id"])
    op.create_index(
        "uq_leave_types_company_name",
        "leave_types",
        ["company_id", sa.text("lower(name)")],
        unique=True,
    )
    enable_tenant_rls("leave_types")

    # 2. leave_balances [RLS + CHECK safety net against concurrent overdraw]
    op.create_table(
        "leave_balances",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("company_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("leave_type_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("year", sa.Integer(), nullable=False),
        sa.Column("allocated_days", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("used_days", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("pending_days", sa.Integer(), server_default=sa.text("0"), nullable=False),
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
        sa.CheckConstraint(
            "allocated_days >= 0 AND used_days >= 0 AND pending_days >= 0 "
            "AND used_days + pending_days <= allocated_days",
            name="ck_leave_balances_nonneg_and_within_allocated",
        ),
        sa.ForeignKeyConstraint(
            ["company_id", "user_id"],
            ["users.company_id", "users.id"],
            name="fk_leave_balances_company_user_users",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["company_id", "leave_type_id"],
            ["leave_types.company_id", "leave_types.id"],
            name="fk_leave_balances_company_type_leave_types",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_leave_balances"),
        sa.UniqueConstraint(
            "company_id",
            "user_id",
            "leave_type_id",
            "year",
            name="uq_leave_balances_tenant_user_type_year",
        ),
    )
    op.create_index("ix_leave_balances_company_id", "leave_balances", ["company_id"])
    enable_tenant_rls("leave_balances")

    # 3. leave_requests [RLS + Idempotency-Key UNIQUE + queue cursor index]
    op.create_table(
        "leave_requests",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("company_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("leave_type_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("start_date", sa.Date(), nullable=False),
        sa.Column("end_date", sa.Date(), nullable=False),
        sa.Column("days_count", sa.Integer(), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=True),
        sa.Column("status", sa.String(length=24), server_default="pending", nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("reviewed_by_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("review_note", sa.String(length=500), nullable=True),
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
        sa.CheckConstraint("days_count > 0", name="ck_leave_requests_days_pos"),
        sa.CheckConstraint("end_date >= start_date", name="ck_leave_requests_valid_dates"),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'cancelled')",
            name="ck_leave_requests_valid_status",
        ),
        sa.ForeignKeyConstraint(
            ["company_id", "user_id"],
            ["users.company_id", "users.id"],
            name="fk_leave_requests_company_user_users",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["company_id", "leave_type_id"],
            ["leave_types.company_id", "leave_types.id"],
            name="fk_leave_requests_company_type_leave_types",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["company_id", "reviewed_by_id"],
            ["users.company_id", "users.id"],
            name="fk_leave_requests_company_reviewer_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_leave_requests"),
        sa.UniqueConstraint(
            "company_id",
            "user_id",
            "idempotency_key",
            name="uq_leave_requests_company_user_idemp",
        ),
    )
    op.create_index("ix_leave_requests_company_id", "leave_requests", ["company_id"])
    op.create_index(
        "ix_leave_requests_queue",
        "leave_requests",
        ["company_id", "status", sa.text("created_at DESC"), sa.text("id DESC")],
    )
    enable_tenant_rls("leave_requests")

    # 4. announcements [RLS + generated weighted tsvector + GIN index + partial cursor index]
    op.create_table(
        "announcements",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("company_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("author_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("department_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("is_pinned", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "search_vector",
            postgresql.TSVECTOR(),
            sa.Computed(
                "setweight(to_tsvector('english', coalesce(title, '')), 'A') || "
                "setweight(to_tsvector('english', coalesce(body, '')), 'B')",
                persisted=True,
            ),
            nullable=True,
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
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["company_id", "author_id"],
            ["users.company_id", "users.id"],
            name="fk_announcements_company_author_users",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["company_id", "department_id"],
            ["departments.company_id", "departments.id"],
            name="fk_announcements_company_dept_departments",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_announcements"),
    )
    op.create_index("ix_announcements_company_id", "announcements", ["company_id"])
    op.create_index(
        "ix_announcements_feed_cursor",
        "announcements",
        ["company_id", sa.text("is_pinned DESC"), sa.text("created_at DESC"), sa.text("id DESC")],
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    op.create_index(
        "ix_announcements_search_vector",
        "announcements",
        ["search_vector"],
        postgresql_using="gin",
    )
    enable_tenant_rls("announcements")

    # 5. media_files [RLS + partial orphan-cleanup index]
    op.create_table(
        "media_files",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("company_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("uploaded_by_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("public_id", sa.String(length=255), nullable=False),
        sa.Column("url", sa.String(length=1024), nullable=False),
        sa.Column("resource_type", sa.String(length=24), server_default="image", nullable=False),
        sa.Column("mime_type", sa.String(length=120), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("is_attached", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "purpose IN ('avatar', 'company_logo', 'announcement', 'hr_doc')",
            name="ck_media_files_valid_purpose",
        ),
        sa.CheckConstraint("size_bytes > 0", name="ck_media_files_size_pos"),
        sa.ForeignKeyConstraint(
            ["company_id", "uploaded_by_id"],
            ["users.company_id", "users.id"],
            name="fk_media_files_company_uploader_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_media_files"),
        sa.UniqueConstraint("public_id", name="uq_media_files_public_id"),
    )
    op.create_index("ix_media_files_company_id", "media_files", ["company_id"])
    op.create_index(
        "ix_media_files_orphans",
        "media_files",
        ["created_at"],
        postgresql_where=sa.text("is_attached = false"),
    )
    enable_tenant_rls("media_files")


def downgrade() -> None:
    disable_tenant_rls("media_files")
    op.drop_table("media_files")

    disable_tenant_rls("announcements")
    op.drop_table("announcements")

    disable_tenant_rls("leave_requests")
    op.drop_table("leave_requests")

    disable_tenant_rls("leave_balances")
    op.drop_table("leave_balances")

    disable_tenant_rls("leave_types")
    op.drop_table("leave_types")
