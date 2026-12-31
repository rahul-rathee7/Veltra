"""Async SQLAlchemy engine, connection pool, and fail-closed PostgreSQL RLS sessions."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import Settings

TENANT_GUC_NAME = "app.current_tenant_id"
SET_TENANT_SQL = text("SELECT set_config('app.current_tenant_id', :tenant_id, true)")

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def build_async_engine(settings: Settings) -> AsyncEngine:
    """Create a tuned asyncpg SQLAlchemy engine matching blueprint pool settings."""
    return create_async_engine(
        settings.DATABASE_URL,
        echo=settings.DEBUG,
        pool_size=settings.DB_POOL_SIZE,
        max_overflow=settings.DB_MAX_OVERFLOW,
        pool_timeout=settings.DB_POOL_TIMEOUT,
        pool_recycle=settings.DB_POOL_RECYCLE,
        pool_pre_ping=settings.DB_POOL_PRE_PING,
    )


def init_db(settings: Settings) -> AsyncEngine:
    """Initialize global async engine and sessionmaker during FastAPI lifespan startup."""
    global _engine, _session_factory
    _engine = build_async_engine(settings)
    _session_factory = async_sessionmaker(
        bind=_engine,
        class_=AsyncSession,
        autoflush=False,
        expire_on_commit=False,
    )
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Return initialized session factory or raise clearly if DB was not started."""
    if _session_factory is None:
        raise RuntimeError("Database session factory is not initialized. Call init_db() first.")
    return _session_factory


async def dispose_db() -> None:
    """Dispose global engine pool cleanly during application shutdown."""
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _session_factory = None


async def set_tenant_context(session: AsyncSession, company_id: uuid.UUID) -> None:
    """Bind tenant_id as a transaction-local PostgreSQL GUC (auto-clears on COMMIT/ROLLBACK)."""
    await session.execute(SET_TENANT_SQL, {"tenant_id": str(company_id)})


@asynccontextmanager
async def tenant_db_session(
    company_id: uuid.UUID,
    *,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> AsyncIterator[AsyncSession]:
    """Open an ACID transaction scoped strictly to one tenant via PostgreSQL RLS."""
    factory = session_factory if session_factory is not None else get_session_factory()
    async with factory() as session, session.begin():
        await set_tenant_context(session, company_id)
        yield session


@asynccontextmanager
async def public_db_session(
    *,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> AsyncIterator[AsyncSession]:
    """Open a DB session without tenant context (RLS remains fail-closed on tenant tables)."""
    factory = session_factory if session_factory is not None else get_session_factory()
    async with factory() as session, session.begin():
        yield session


async def check_db_health(timeout_seconds: float = 2.0) -> bool:
    """Run a lightweight SELECT 1 probe against PostgreSQL with a bounded timeout."""
    if _engine is None:
        return False

    try:
        async with asyncio.timeout(timeout_seconds), _engine.connect() as conn:
            result = await conn.execute(text("SELECT 1"))
            return result.scalar() == 1
    except Exception:
        return False
