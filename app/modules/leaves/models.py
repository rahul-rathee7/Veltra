"""ORM models for leave_types, leave_balances (CHECK constraints) & leave_requests."""

from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDPrimaryKeyMixin


class LeaveType(UUIDPrimaryKeyMixin, TenantMixin, TimestampMixin, Base):
    """Per-company leave policy (e.g., Annual, Sick, Unpaid)."""

    __tablename__ = "leave_types"
    __table_args__ = (
        UniqueConstraint("company_id", "id", name="uq_leave_types_company_id_id"),
        Index(
            "uq_leave_types_company_name",
            "company_id",
            text("lower(name)"),
            unique=True,
        ),
        CheckConstraint("default_days >= 0", name="ck_leave_types_default_days_nonneg"),
    )

    name: Mapped[str] = mapped_column(String(80), nullable=False)
    default_days: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    is_paid: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))


class LeaveBalance(UUIDPrimaryKeyMixin, TenantMixin, TimestampMixin, Base):
    """Annual balance row locked with `SELECT ... FOR UPDATE` and guarded by CHECK."""

    __tablename__ = "leave_balances"
    __table_args__ = (
        ForeignKeyConstraint(
            ["company_id", "user_id"],
            ["users.company_id", "users.id"],
            ondelete="CASCADE",
            name="fk_leave_balances_company_user_users",
        ),
        ForeignKeyConstraint(
            ["company_id", "leave_type_id"],
            ["leave_types.company_id", "leave_types.id"],
            ondelete="RESTRICT",
            name="fk_leave_balances_company_type_leave_types",
        ),
        UniqueConstraint(
            "company_id",
            "user_id",
            "leave_type_id",
            "year",
            name="uq_leave_balances_tenant_user_type_year",
        ),
        CheckConstraint(
            "allocated_days >= 0 AND used_days >= 0 AND pending_days >= 0 "
            "AND used_days + pending_days <= allocated_days",
            name="ck_leave_balances_nonneg_and_within_allocated",
        ),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    leave_type_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    year: Mapped[int] = mapped_column(Integer, nullable=False)
    allocated_days: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    used_days: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    pending_days: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))


class LeaveRequest(UUIDPrimaryKeyMixin, TenantMixin, TimestampMixin, Base):
    """Employee leave request with idempotency key and review audit fields."""

    __tablename__ = "leave_requests"
    __table_args__ = (
        ForeignKeyConstraint(
            ["company_id", "user_id"],
            ["users.company_id", "users.id"],
            ondelete="CASCADE",
            name="fk_leave_requests_company_user_users",
        ),
        ForeignKeyConstraint(
            ["company_id", "leave_type_id"],
            ["leave_types.company_id", "leave_types.id"],
            ondelete="RESTRICT",
            name="fk_leave_requests_company_type_leave_types",
        ),
        ForeignKeyConstraint(
            ["company_id", "reviewed_by_id"],
            ["users.company_id", "users.id"],
            ondelete="SET NULL",
            name="fk_leave_requests_company_reviewer_users",
        ),
        UniqueConstraint(
            "company_id",
            "user_id",
            "idempotency_key",
            name="uq_leave_requests_company_user_idemp",
        ),
        CheckConstraint("days_count > 0", name="ck_leave_requests_days_pos"),
        CheckConstraint("end_date >= start_date", name="ck_leave_requests_valid_dates"),
        CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'cancelled')",
            name="ck_leave_requests_valid_status",
        ),
        Index(
            "ix_leave_requests_queue",
            "company_id",
            "status",
            text("created_at DESC"),
            text("id DESC"),
        ),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    leave_type_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    start_date: Mapped[date] = mapped_column(Date, nullable=False)
    end_date: Mapped[date] = mapped_column(Date, nullable=False)
    days_count: Mapped[int] = mapped_column(Integer, nullable=False)
    reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, server_default="pending")
    idempotency_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    reviewed_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_note: Mapped[str | None] = mapped_column(String(500), nullable=True)
