"""Pure async SQLAlchemy repository for Phase 2 auth entities and RLS-safe lookups."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.auth.models import (
    Company,
    EmailToken,
    RecoveryCode,
    RefreshSession,
    Role,
    User,
)

_SET_LOOKUP_EMAIL_SQL = text("SELECT set_config('app.lookup_email', :val, true)")
_SET_LOOKUP_REFRESH_SQL = text("SELECT set_config('app.lookup_token_hash', :val, true)")
_SET_LOOKUP_EMAIL_TOKEN_SQL = text("SELECT set_config('app.lookup_email_token_hash', :val, true)")


class AuthRepository:
    """Encapsulates parameterized SQLAlchemy queries for auth & session tables."""

    async def get_role_by_name(self, session: AsyncSession, name: str) -> Role | None:
        result = await session.execute(select(Role).where(Role.name == name))
        return result.scalar_one_or_none()

    async def company_slug_exists(self, session: AsyncSession, slug: str) -> bool:
        result = await session.execute(select(Company.id).where(Company.slug == slug))
        return result.scalar_one_or_none() is not None

    async def create_company(self, session: AsyncSession, company: Company) -> Company:
        session.add(company)
        await session.flush()
        return company

    async def create_user(self, session: AsyncSession, user: User) -> User:
        session.add(user)
        await session.flush()
        return user

    async def get_user_by_id(self, session: AsyncSession, user_id: uuid.UUID) -> User | None:
        result = await session.execute(
            select(User).where(User.id == user_id, User.deleted_at.is_(None))
        )
        return result.scalar_one_or_none()

    async def find_user_for_login(self, session: AsyncSession, email: str) -> User | None:
        """Exact-match pre-auth lookup using narrow RLS SELECT policy (1 row max)."""
        normalized = email.strip().lower()
        await session.execute(_SET_LOOKUP_EMAIL_SQL, {"val": normalized})
        result = await session.execute(
            select(User).where(User.email == normalized, User.deleted_at.is_(None))
        )
        return result.scalar_one_or_none()

    async def lookup_refresh_tenant(
        self,
        session: AsyncSession,
        token_hash: str,
    ) -> tuple[uuid.UUID, uuid.UUID] | None:
        """Resolve (company_id, session_id) by exact SHA-256 hash prior to tenant binding."""
        await session.execute(_SET_LOOKUP_REFRESH_SQL, {"val": token_hash})
        result = await session.execute(
            select(RefreshSession.company_id, RefreshSession.id).where(
                RefreshSession.token_hash == token_hash
            )
        )
        row = result.first()
        if row is None:
            return None
        return (row[0], row[1])

    async def get_refresh_session_for_update(
        self,
        session: AsyncSession,
        session_id: uuid.UUID,
    ) -> RefreshSession | None:
        """Lock a refresh session row (`SELECT ... FOR UPDATE`) to stop concurrent rotation."""
        result = await session.execute(
            select(RefreshSession).where(RefreshSession.id == session_id).with_for_update()
        )
        return result.scalar_one_or_none()

    async def create_refresh_session(
        self,
        session: AsyncSession,
        refresh_session: RefreshSession,
    ) -> RefreshSession:
        session.add(refresh_session)
        await session.flush()
        return refresh_session

    async def list_active_sessions(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        now: datetime,
    ) -> list[RefreshSession]:
        result = await session.execute(
            select(RefreshSession)
            .where(
                RefreshSession.user_id == user_id,
                RefreshSession.revoked_at.is_(None),
                RefreshSession.expires_at > now,
            )
            .order_by(RefreshSession.last_used_at.desc(), RefreshSession.created_at.desc())
        )
        return list(result.scalars().all())

    async def revoke_family(
        self,
        session: AsyncSession,
        *,
        family_id: uuid.UUID,
        revoked_at: datetime,
    ) -> list[uuid.UUID]:
        """Revoke every active token in a family (called on reuse detection)."""
        result = await session.execute(
            update(RefreshSession)
            .where(
                RefreshSession.family_id == family_id,
                RefreshSession.revoked_at.is_(None),
            )
            .values(revoked_at=revoked_at)
            .returning(RefreshSession.id)
        )
        return list(result.scalars().all())

    async def revoke_all_user_sessions(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        revoked_at: datetime,
    ) -> list[uuid.UUID]:
        """Revoke all active refresh sessions for a user (password reset / sign-out all)."""
        result = await session.execute(
            update(RefreshSession)
            .where(
                RefreshSession.user_id == user_id,
                RefreshSession.revoked_at.is_(None),
            )
            .values(revoked_at=revoked_at)
            .returning(RefreshSession.id)
        )
        return list(result.scalars().all())

    async def revoke_session_by_id(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        session_id: uuid.UUID,
        revoked_at: datetime,
    ) -> bool:
        result = await session.execute(
            update(RefreshSession)
            .where(
                RefreshSession.id == session_id,
                RefreshSession.user_id == user_id,
                RefreshSession.revoked_at.is_(None),
            )
            .values(revoked_at=revoked_at)
            .returning(RefreshSession.id)
        )
        return result.scalar_one_or_none() is not None

    async def replace_recovery_codes(
        self,
        session: AsyncSession,
        *,
        company_id: uuid.UUID,
        user_id: uuid.UUID,
        code_hashes: list[str],
    ) -> None:
        from sqlalchemy import delete

        await session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user_id))
        for code_hash in code_hashes:
            session.add(RecoveryCode(company_id=company_id, user_id=user_id, code_hash=code_hash))
        await session.flush()

    async def delete_recovery_codes(self, session: AsyncSession, *, user_id: uuid.UUID) -> None:
        from sqlalchemy import delete

        await session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user_id))

    async def find_unused_recovery_code(
        self,
        session: AsyncSession,
        *,
        user_id: uuid.UUID,
        code_hash: str,
    ) -> RecoveryCode | None:
        result = await session.execute(
            select(RecoveryCode)
            .where(
                RecoveryCode.user_id == user_id,
                RecoveryCode.code_hash == code_hash,
                RecoveryCode.used_at.is_(None),
            )
            .with_for_update()
        )
        return result.scalar_one_or_none()

    async def create_email_token(self, session: AsyncSession, token: EmailToken) -> EmailToken:
        session.add(token)
        await session.flush()
        return token

    async def lookup_email_token_tenant(
        self,
        session: AsyncSession,
        token_hash: str,
    ) -> tuple[uuid.UUID, uuid.UUID] | None:
        await session.execute(_SET_LOOKUP_EMAIL_TOKEN_SQL, {"val": token_hash})
        result = await session.execute(
            select(EmailToken.company_id, EmailToken.id).where(EmailToken.token_hash == token_hash)
        )
        row = result.first()
        if row is None:
            return None
        return (row[0], row[1])

    async def get_email_token_for_update(
        self,
        session: AsyncSession,
        token_id: uuid.UUID,
    ) -> EmailToken | None:
        result = await session.execute(
            select(EmailToken).where(EmailToken.id == token_id).with_for_update()
        )
        return result.scalar_one_or_none()
