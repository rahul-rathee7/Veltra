"""RBAC permission lookup with Redis caching (1h TTL) and rank anti-escalation helpers."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Annotated

import structlog
from fastapi import Depends
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ForbiddenError
from app.db.redis import global_key
from app.db.session import get_session_factory, public_db_session
from app.modules.auth.dependencies import AuthContext, get_current_auth, get_optional_redis
from app.modules.auth.models import Role
from app.modules.rbac.models import Permission, RolePermission

logger = structlog.get_logger(__name__)

PERMISSION_CACHE_TTL_SECONDS = 3600

ROLE_RANKS: dict[str, int] = {
    "employee": 1,
    "manager": 2,
    "hr": 3,
    "admin": 4,
    "owner": 5,
}


def role_rank(role_name: str) -> int:
    return ROLE_RANKS.get(role_name, 0)


def assert_can_manage_target_role(
    *,
    actor_role: str,
    target_role: str,
    allow_equal_for_owner: bool = True,
) -> None:
    """Anti-escalation rule matching Veltro Blueprint Section 07.

    - Owner (5): can assign/manage any role up to Owner (transfer handles ownership).
    - Admin (4): can assign/manage rank <= Admin (4), NEVER Owner (5).
    - HR (3): can invite/manage rank <= Manager (2), NEVER HR/Admin/Owner.
    - Manager/Employee: cannot assign roles or invite/deactivate users.
    """
    a_rank = role_rank(actor_role)
    t_rank = role_rank(target_role)
    if a_rank == 5 and (allow_equal_for_owner or t_rank < 5):
        return
    if a_rank == 4 and t_rank <= 4:
        return
    if a_rank == 3 and t_rank <= 2:
        return
    raise ForbiddenError(
        f"Role '{actor_role}' is not permitted to manage role '{target_role}'.",
        slug="role-escalation-denied",
    )


async def get_permissions_for_role(
    role_name: str,
    *,
    redis_client: Redis | None = None,
    session: AsyncSession | None = None,
) -> frozenset[str]:
    """Return cached permission codes for a role (Redis 1h TTL -> Postgres fallback)."""
    cache_key = global_key("rbac", "perms", role_name)
    if redis_client is not None:
        try:
            cached = await redis_client.get(cache_key)
            if cached is not None:
                parsed = json.loads(cached)
                if isinstance(parsed, list):
                    return frozenset(str(code) for code in parsed)
        except Exception as exc:
            logger.warning("rbac_cache_read_failed", role=role_name, error=type(exc).__name__)

    async def _query(db: AsyncSession) -> frozenset[str]:
        stmt = (
            select(Permission.code)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .join(Role, Role.id == RolePermission.role_id)
            .where(Role.name == role_name)
        )
        rows = (await db.execute(stmt)).scalars().all()
        return frozenset(rows)

    if session is not None:
        perms = await _query(session)
    else:
        async with public_db_session(session_factory=get_session_factory()) as db:
            perms = await _query(db)

    if redis_client is not None:
        try:
            await redis_client.setex(
                cache_key,
                PERMISSION_CACHE_TTL_SECONDS,
                json.dumps(sorted(perms)),
            )
        except Exception as exc:
            logger.warning("rbac_cache_write_failed", role=role_name, error=type(exc).__name__)

    return perms


def require_permissions(*required: str) -> Callable[..., Awaitable[AuthContext]]:
    """Declarative FastAPI dependency guard enforcing permission-based RBAC."""

    async def _dependency(
        auth: Annotated[AuthContext, Depends(get_current_auth)],
        redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
    ) -> AuthContext:
        granted = await get_permissions_for_role(auth.role, redis_client=redis_client)
        missing = [perm for perm in required if perm not in granted]
        if missing:
            raise ForbiddenError(
                f"Missing required permission(s): {', '.join(missing)}.",
                slug="permission-denied",
            )
        return auth

    return _dependency
