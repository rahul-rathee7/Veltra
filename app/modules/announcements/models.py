"""ORM model for announcements with weighted PostgreSQL tsvector + GIN index."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import (
    Boolean,
    Computed,
    ForeignKeyConstraint,
    Index,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import TSVECTOR, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, SoftDeleteMixin, TenantMixin, TimestampMixin, UUIDPrimaryKeyMixin


class Announcement(UUIDPrimaryKeyMixin, TenantMixin, TimestampMixin, SoftDeleteMixin, Base):
    """Company-wide or department-scoped announcement with weighted FTS vector."""

    __tablename__ = "announcements"
    __table_args__ = (
        ForeignKeyConstraint(
            ["company_id", "author_id"],
            ["users.company_id", "users.id"],
            ondelete="CASCADE",
            name="fk_announcements_company_author_users",
        ),
        ForeignKeyConstraint(
            ["company_id", "department_id"],
            ["departments.company_id", "departments.id"],
            ondelete="SET NULL",
            name="fk_announcements_company_dept_departments",
        ),
        Index(
            "ix_announcements_feed_cursor",
            "company_id",
            text("is_pinned DESC"),
            text("created_at DESC"),
            text("id DESC"),
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index(
            "ix_announcements_search_vector",
            "search_vector",
            postgresql_using="gin",
        ),
    )

    author_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    department_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    is_pinned: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))

    # Weighted generated tsvector (title=A, body=B) kept automatically in sync by PostgreSQL
    search_vector: Mapped[Any] = mapped_column(
        TSVECTOR,
        Computed(
            "setweight(to_tsvector('english', coalesce(title, '')), 'A') || "
            "setweight(to_tsvector('english', coalesce(body, '')), 'B')",
            persisted=True,
        ),
        nullable=True,
    )
