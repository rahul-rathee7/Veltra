"""ORM model for tenant-namespaced Cloudinary media metadata & orphan cleanup tracking."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, UUIDPrimaryKeyMixin


class MediaFile(UUIDPrimaryKeyMixin, TenantMixin, Base):
    """Metadata row for files uploaded directly to Cloudinary (never through API RAM)."""

    __tablename__ = "media_files"
    __table_args__ = (
        ForeignKeyConstraint(
            ["company_id", "uploaded_by_id"],
            ["users.company_id", "users.id"],
            ondelete="CASCADE",
            name="fk_media_files_company_uploader_users",
        ),
        UniqueConstraint("public_id", name="uq_media_files_public_id"),
        CheckConstraint(
            "purpose IN ('avatar', 'company_logo', 'announcement', 'hr_doc')",
            name="ck_media_files_valid_purpose",
        ),
        CheckConstraint("size_bytes > 0", name="ck_media_files_size_pos"),
        Index(
            "ix_media_files_orphans",
            "created_at",
            postgresql_where=text("is_attached = false"),
        ),
    )

    uploaded_by_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)
    public_id: Mapped[str] = mapped_column(String(255), nullable=False)
    url: Mapped[str] = mapped_column(String(1024), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(24), nullable=False, server_default="image")
    mime_type: Mapped[str] = mapped_column(String(120), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    is_attached: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
