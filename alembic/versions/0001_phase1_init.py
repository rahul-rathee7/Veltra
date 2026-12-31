"""Phase 1 baseline migration (pgcrypto extension ready for UUIDv4/schema tables).

Revision ID: 0001_phase1_init
Revises:
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0001_phase1_init"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto;")


def downgrade() -> None:
    # Keep pgcrypto extension installed on downgrade to avoid breaking shared DB objects.
    pass
