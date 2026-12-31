"""ORM models for departments and 1:1 employee_profiles (w/ encrypted HR fields)."""

from __future__ import annotations

import uuid
from datetime import date

from sqlalchemy import (
    CheckConstraint,
    Date,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, SoftDeleteMixin, TenantMixin, TimestampMixin, UUIDPrimaryKeyMixin


class Department(UUIDPrimaryKeyMixin, TenantMixin, TimestampMixin, SoftDeleteMixin, Base):
    """Tenant-scoped org department with optional head user (composite FKs)."""

    __tablename__ = "departments"
    __table_args__ = (
        UniqueConstraint("company_id", "id", name="uq_departments_company_id_id"),
        ForeignKeyConstraint(
            ["company_id", "head_user_id"],
            ["users.company_id", "users.id"],
            ondelete="SET NULL",
            name="fk_departments_company_head_user_users",
        ),
        Index(
            "uq_departments_company_name_active",
            "company_id",
            text("lower(name)"),
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
    )

    name: Mapped[str] = mapped_column(String(100), nullable=False)
    code: Mapped[str | None] = mapped_column(String(24), nullable=True)
    head_user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)


class EmployeeProfile(TenantMixin, TimestampMixin, Base):
    """1:1 HR profile for a user — sensitive columns are AES-256-GCM encrypted at rest."""

    __tablename__ = "employee_profiles"
    __table_args__ = (
        ForeignKeyConstraint(
            ["company_id", "user_id"],
            ["users.company_id", "users.id"],
            ondelete="CASCADE",
            name="fk_employee_profiles_company_user_users",
        ),
        ForeignKeyConstraint(
            ["company_id", "department_id"],
            ["departments.company_id", "departments.id"],
            ondelete="SET NULL",
            name="fk_employee_profiles_company_dept_departments",
        ),
        ForeignKeyConstraint(
            ["company_id", "manager_id"],
            ["users.company_id", "users.id"],
            ondelete="SET NULL",
            name="fk_employee_profiles_company_manager_users",
        ),
        UniqueConstraint("company_id", "employee_code", name="uq_employee_profiles_company_code"),
        CheckConstraint(
            "employment_status IN ('active', 'on_leave', 'terminated')",
            name="ck_employee_profiles_valid_status",
        ),
        Index(
            "ix_employee_profiles_dir",
            "company_id",
            "department_id",
            "employment_status",
        ),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    department_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    manager_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    employee_code: Mapped[str | None] = mapped_column(String(32), nullable=True)
    job_title: Mapped[str | None] = mapped_column(String(120), nullable=True)
    phone: Mapped[str | None] = mapped_column(String(32), nullable=True)
    joining_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    avatar_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    avatar_public_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    employment_status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        server_default="active",
    )

    # AES-256-GCM encrypted HR fields (key-ID versioned + AAD bound to company_id:user_id)
    salary_enc: Mapped[str | None] = mapped_column(String(512), nullable=True)
    tax_id_enc: Mapped[str | None] = mapped_column(String(512), nullable=True)
    bank_account_enc: Mapped[str | None] = mapped_column(String(512), nullable=True)
    hr_notes_enc: Mapped[str | None] = mapped_column(String(2048), nullable=True)
