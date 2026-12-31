"""Phase 3 schema: RBAC permissions, departments, employee_profiles, invitations, audit_logs.

Revision ID: 0003_phase3_rbac_employees_audit
Revises: 0002_phase2_auth_schema
Create Date: 2026-12-31
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.db.rls import disable_tenant_rls, enable_tenant_rls

revision: str = "0003_phase3_rbac_employees_audit"
down_revision: str | None = "0002_phase2_auth_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_ROLE_IDS: dict[str, str] = {
    "owner": "11111111-0000-4000-8000-000000000005",
    "admin": "11111111-0000-4000-8000-000000000004",
    "hr": "11111111-0000-4000-8000-000000000003",
    "manager": "11111111-0000-4000-8000-000000000002",
    "employee": "11111111-0000-4000-8000-000000000001",
}

_SEED_PERMISSIONS: list[tuple[str, str]] = [
    ("company:read", "Read current company details and settings"),
    ("company:write", "Update company profile, logo, and 2FA policy"),
    ("company:transfer_ownership", "Transfer company ownership to another active user"),
    ("department:read", "View company departments"),
    ("department:write", "Create, update, and soft-delete departments"),
    ("employee:read", "View basic company employee directory"),
    ("employee:read_sensitive", "View HR sensitive fields (salary, tax, bank, notes)"),
    ("employee:write", "Edit non-sensitive employee HR profile fields"),
    ("employee:write_sensitive", "Edit encrypted salary, tax ID, bank, and HR notes"),
    ("employee:deactivate", "Deactivate employee accounts and revoke sessions"),
    ("invitation:manage", "Send, list, and revoke company invitations"),
    ("role:assign", "Change employee role within anti-escalation limits"),
    ("audit:read", "Read immutable tenant audit logs"),
    ("webhook:manage", "Manage outbound HMAC webhook endpoints"),
    ("leave:read_all", "View all company leave requests and balances"),
    ("leave:approve", "Approve or reject leave requests"),
    ("announcement:write", "Create or edit announcements"),
]

_ROLE_PERM_MATRIX: dict[str, list[str]] = {
    "employee": ["company:read", "department:read", "employee:read"],
    "manager": [
        "company:read",
        "department:read",
        "employee:read",
        "leave:approve",
        "announcement:write",
    ],
    "hr": [
        "company:read",
        "department:read",
        "department:write",
        "employee:read",
        "employee:read_sensitive",
        "employee:write",
        "employee:write_sensitive",
        "employee:deactivate",
        "invitation:manage",
        "role:assign",
        "leave:read_all",
        "leave:approve",
        "announcement:write",
    ],
    "admin": [
        "company:read",
        "company:write",
        "department:read",
        "department:write",
        "employee:read",
        "employee:read_sensitive",
        "employee:write",
        "employee:write_sensitive",
        "employee:deactivate",
        "invitation:manage",
        "role:assign",
        "audit:read",
        "webhook:manage",
        "leave:read_all",
        "leave:approve",
        "announcement:write",
    ],
    "owner": [code for code, _ in _SEED_PERMISSIONS],
}


def upgrade() -> None:
    # 1. permissions & role_permissions (seeded global tables, read-only for veltro_app)
    op.create_table(
        "permissions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("code", sa.String(length=64), nullable=False),
        sa.Column("description", sa.String(length=200), server_default="", nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_permissions"),
        sa.UniqueConstraint("code", name="uq_permissions_code"),
    )
    op.create_table(
        "role_permissions",
        sa.Column("role_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("permission_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["role_id"],
            ["roles.id"],
            name="fk_role_permissions_role_id_roles",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["permission_id"],
            ["permissions.id"],
            name="fk_role_permissions_permission_id_permissions",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("role_id", "permission_id", name="pk_role_permissions"),
    )

    perm_ids = {
        code: str(uuid.uuid5(uuid.NAMESPACE_DNS, f"veltro.perm.{code}"))
        for code, _ in _SEED_PERMISSIONS
    }
    perm_tbl = sa.table(
        "permissions",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("code", sa.String),
        sa.column("description", sa.String),
    )
    op.bulk_insert(
        perm_tbl,
        [
            {"id": perm_ids[code], "code": code, "description": desc}
            for code, desc in _SEED_PERMISSIONS
        ],
    )
    rp_tbl = sa.table(
        "role_permissions",
        sa.column("role_id", postgresql.UUID(as_uuid=True)),
        sa.column("permission_id", postgresql.UUID(as_uuid=True)),
    )
    op.bulk_insert(
        rp_tbl,
        [
            {"role_id": _ROLE_IDS[role_name], "permission_id": perm_ids[code]}
            for role_name, codes in _ROLE_PERM_MATRIX.items()
            for code in codes
        ],
    )
    op.execute("REVOKE INSERT, UPDATE, DELETE ON TABLE permissions FROM veltro_app;")
    op.execute("REVOKE INSERT, UPDATE, DELETE ON TABLE role_permissions FROM veltro_app;")

    # 2. departments [RLS + composite FK target (company_id, id)]
    op.create_table(
        "departments",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("company_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("code", sa.String(length=24), nullable=True),
        sa.Column("head_user_id", postgresql.UUID(as_uuid=True), nullable=True),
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
            ["company_id", "head_user_id"],
            ["users.company_id", "users.id"],
            name="fk_departments_company_head_user_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_departments"),
        sa.UniqueConstraint("company_id", "id", name="uq_departments_company_id_id"),
    )
    op.create_index("ix_departments_company_id", "departments", ["company_id"])
    op.create_index(
        "uq_departments_company_name_active",
        "departments",
        ["company_id", sa.text("lower(name)")],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
    )
    enable_tenant_rls("departments")

    # 3. employee_profiles [RLS + 1:1 w/ users + composite FKs + encrypted HR columns]
    op.create_table(
        "employee_profiles",
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("company_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("department_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("manager_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("employee_code", sa.String(length=32), nullable=True),
        sa.Column("job_title", sa.String(length=120), nullable=True),
        sa.Column("phone", sa.String(length=32), nullable=True),
        sa.Column("joining_date", sa.Date(), nullable=True),
        sa.Column("avatar_url", sa.String(length=512), nullable=True),
        sa.Column("avatar_public_id", sa.String(length=255), nullable=True),
        sa.Column(
            "employment_status",
            sa.String(length=24),
            server_default="active",
            nullable=False,
        ),
        sa.Column("salary_enc", sa.String(length=512), nullable=True),
        sa.Column("tax_id_enc", sa.String(length=512), nullable=True),
        sa.Column("bank_account_enc", sa.String(length=512), nullable=True),
        sa.Column("hr_notes_enc", sa.String(length=2048), nullable=True),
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
            "employment_status IN ('active', 'on_leave', 'terminated')",
            name="ck_employee_profiles_valid_status",
        ),
        sa.ForeignKeyConstraint(
            ["company_id", "user_id"],
            ["users.company_id", "users.id"],
            name="fk_employee_profiles_company_user_users",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["company_id", "department_id"],
            ["departments.company_id", "departments.id"],
            name="fk_employee_profiles_company_dept_departments",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["company_id", "manager_id"],
            ["users.company_id", "users.id"],
            name="fk_employee_profiles_company_manager_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("user_id", name="pk_employee_profiles"),
        sa.UniqueConstraint(
            "company_id", "employee_code", name="uq_employee_profiles_company_code"
        ),
    )
    op.create_index("ix_employee_profiles_company_id", "employee_profiles", ["company_id"])
    op.create_index(
        "ix_employee_profiles_dir",
        "employee_profiles",
        ["company_id", "department_id", "employment_status"],
    )
    enable_tenant_rls("employee_profiles")

    # 4. invitations [RLS + partial unique pending invite + narrow pre-auth hash policy]
    op.create_table(
        "invitations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("company_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("full_name", sa.String(length=120), nullable=False),
        sa.Column("role_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("department_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("invited_by_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["role_id"],
            ["roles.id"],
            name="fk_invitations_role_id_roles",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["company_id", "department_id"],
            ["departments.company_id", "departments.id"],
            name="fk_invitations_company_dept_departments",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["company_id", "invited_by_id"],
            ["users.company_id", "users.id"],
            name="fk_invitations_company_inviter_users",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_invitations"),
        sa.UniqueConstraint("token_hash", name="uq_invitations_token_hash"),
    )
    op.create_index("ix_invitations_company_id", "invitations", ["company_id"])
    op.create_index(
        "uq_invitations_pending_company_email",
        "invitations",
        ["company_id", sa.text("lower(email)")],
        unique=True,
        postgresql_where=sa.text("accepted_at IS NULL AND revoked_at IS NULL"),
    )
    enable_tenant_rls("invitations")
    op.execute(
        """
        CREATE POLICY auth_invite_lookup_policy ON invitations FOR SELECT
          USING (
            current_setting('app.lookup_invite_token_hash', true) IS NOT NULL
            AND current_setting('app.lookup_invite_token_hash', true) <> ''
            AND token_hash = current_setting('app.lookup_invite_token_hash', true)
          );
        """
    )

    # 5. audit_logs [RLS + APPEND-ONLY for veltro_app]
    op.create_table(
        "audit_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("company_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("action", sa.String(length=80), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_audit_logs"),
    )
    op.create_index("ix_audit_logs_company_id", "audit_logs", ["company_id"])
    op.create_index(
        "ix_audit_logs_company_created_id", "audit_logs", ["company_id", "created_at", "id"]
    )
    op.create_index(
        "ix_audit_logs_company_resource",
        "audit_logs",
        ["company_id", "resource_type", "resource_id"],
    )
    enable_tenant_rls("audit_logs")
    # Append-only immutability: runtime app role can INSERT and SELECT, NEVER UPDATE or DELETE
    op.execute("REVOKE UPDATE, DELETE ON TABLE audit_logs FROM veltro_app;")


def downgrade() -> None:
    disable_tenant_rls("audit_logs")
    op.drop_table("audit_logs")

    op.execute("DROP POLICY IF EXISTS auth_invite_lookup_policy ON invitations;")
    disable_tenant_rls("invitations")
    op.drop_table("invitations")

    disable_tenant_rls("employee_profiles")
    op.drop_table("employee_profiles")

    disable_tenant_rls("departments")
    op.drop_table("departments")

    op.drop_table("role_permissions")
    op.drop_table("permissions")
