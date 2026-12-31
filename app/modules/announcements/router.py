"""Announcements endpoints (/api/v1/announcements): GIN FTS, Redis cache, ETag & cursor paging."""

from __future__ import annotations

import hashlib
import json
import random
import uuid
from datetime import UTC, datetime
from typing import Annotated

import structlog
from fastapi import APIRouter, Depends, Header, Query, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from redis.asyncio import Redis
from sqlalchemy import and_, func, or_, select

from app.core.exceptions import ForbiddenError, NotFoundError
from app.core.pagination import CursorPage, decode_cursor, encode_cursor
from app.db.redis import tenant_key
from app.db.session import tenant_db_session
from app.modules.announcements.models import Announcement
from app.modules.audit.service import record_audit_event
from app.modules.auth.dependencies import (
    AuthContext,
    client_ip,
    get_current_auth,
    get_optional_redis,
)
from app.modules.employees.models import Department, EmployeeProfile
from app.modules.rbac.service import get_permissions_for_role, require_permissions

logger = structlog.get_logger(__name__)
router = APIRouter(prefix="/announcements", tags=["Announcements"])

FEED_CACHE_TTL_SECONDS = 120


class AnnouncementCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=2, max_length=200)
    body: str = Field(min_length=2, max_length=10000)
    department_id: uuid.UUID | None = None
    is_pinned: bool = False


class AnnouncementUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=2, max_length=200)
    body: str | None = Field(default=None, min_length=2, max_length=10000)
    is_pinned: bool | None = None


class AnnouncementResponse(BaseModel):
    id: uuid.UUID
    author_id: uuid.UUID
    department_id: uuid.UUID | None
    title: str
    body: str
    is_pinned: bool
    created_at: datetime
    updated_at: datetime


class AnnouncementSearchItem(AnnouncementResponse):
    rank: float


def _to_response(row: Announcement) -> AnnouncementResponse:
    return AnnouncementResponse(
        id=row.id,
        author_id=row.author_id,
        department_id=row.department_id,
        title=row.title,
        body=row.body,
        is_pinned=row.is_pinned,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _compute_etag(payload_json: str) -> str:
    digest = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()[:24]
    return f'"{digest}"'


async def _invalidate_feed_cache(redis_client: Redis | None, company_id: uuid.UUID) -> None:
    if redis_client is None:
        return
    pattern = tenant_key(company_id, "ann", "feed", "*")
    try:
        keys = [k async for k in redis_client.scan_iter(match=pattern, count=100)]
        if keys:
            await redis_client.delete(*keys)
    except Exception as exc:
        logger.warning("ann_cache_invalidate_failed", error=type(exc).__name__)


@router.get(
    "",
    response_model=CursorPage[AnnouncementResponse],
    summary="List announcements (cursor-paged, Redis cache-aside + ETag/304)",
)
async def list_announcements(
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    cursor: Annotated[str | None, Query()] = None,
    if_none_match: Annotated[str | None, Header(alias="If-None-Match")] = None,
) -> Response:
    perms = await get_permissions_for_role(auth.role, redis_client=redis_client)
    is_hr_plus = "leave:read_all" in perms

    async with tenant_db_session(auth.company_id) as session:
        caller_dept_id: uuid.UUID | None = None
        if not is_hr_plus:
            caller_dept_id = (
                await session.execute(
                    select(EmployeeProfile.department_id).where(
                        EmployeeProfile.user_id == auth.user_id
                    )
                )
            ).scalar_one_or_none()

        # Cache first unfiltered page per (company_id, visibility_scope, limit)
        cache_key: str | None = None
        if cursor is None:
            scope_tag = "all" if is_hr_plus else f"dept_{caller_dept_id or 'none'}"
            cache_key = tenant_key(auth.company_id, "ann", "feed", scope_tag, str(limit))
            if redis_client is not None:
                try:
                    cached = await redis_client.get(cache_key)
                    if cached is not None:
                        cached_str = (
                            cached.decode("utf-8") if isinstance(cached, bytes) else str(cached)
                        )
                        etag = _compute_etag(cached_str)
                        if if_none_match == etag:
                            return Response(
                                status_code=status.HTTP_304_NOT_MODIFIED,
                                headers={"ETag": etag},
                            )
                        return JSONResponse(
                            content=json.loads(cached_str),
                            headers={
                                "ETag": etag,
                                "Cache-Control": "private, max-age=30",
                                "X-Cache": "HIT",
                            },
                        )
                except Exception as exc:
                    logger.warning("ann_cache_read_failed", error=type(exc).__name__)

        stmt = select(Announcement).where(Announcement.deleted_at.is_(None))
        if not is_hr_plus:
            if caller_dept_id is not None:
                stmt = stmt.where(
                    or_(
                        Announcement.department_id.is_(None),
                        Announcement.department_id == caller_dept_id,
                    )
                )
            else:
                stmt = stmt.where(Announcement.department_id.is_(None))

        if cursor:
            c_ts, c_id = decode_cursor(cursor)
            stmt = stmt.where(
                or_(
                    Announcement.created_at < c_ts,
                    and_(Announcement.created_at == c_ts, Announcement.id < c_id),
                )
            )

        stmt = stmt.order_by(
            Announcement.is_pinned.desc(),
            Announcement.created_at.desc(),
            Announcement.id.desc(),
        ).limit(limit + 1)
        rows = list((await session.execute(stmt)).scalars().all())
        has_more = len(rows) > limit
        page_rows = rows[:limit]
        next_cursor = (
            encode_cursor(page_rows[-1].created_at, page_rows[-1].id)
            if has_more and page_rows
            else None
        )
        page: CursorPage[AnnouncementResponse] = CursorPage(
            items=[_to_response(r) for r in page_rows],
            next_cursor=next_cursor,
            has_more=has_more,
            limit=limit,
        )
        payload_json = page.model_dump_json()
        etag = _compute_etag(payload_json)

        if cache_key is not None and redis_client is not None:
            try:
                jitter = random.randint(0, 20)  # noqa: S311
                await redis_client.setex(cache_key, FEED_CACHE_TTL_SECONDS + jitter, payload_json)
            except Exception as exc:
                logger.warning("ann_cache_write_failed", error=type(exc).__name__)

        if if_none_match == etag:
            return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})

        return JSONResponse(
            content=json.loads(payload_json),
            headers={
                "ETag": etag,
                "Cache-Control": "private, max-age=30",
                "X-Cache": "MISS",
            },
        )


@router.get(
    "/search",
    response_model=list[AnnouncementSearchItem],
    summary="Weighted PostgreSQL GIN full-text search across announcements",
)
async def search_announcements(
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
    q: Annotated[str, Query(min_length=1, max_length=200)],
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> list[AnnouncementSearchItem]:
    perms = await get_permissions_for_role(auth.role, redis_client=redis_client)
    is_hr_plus = "leave:read_all" in perms

    ts_query = func.plainto_tsquery("english", q.strip())
    rank_expr = func.ts_rank(Announcement.search_vector, ts_query).label("rank")

    async with tenant_db_session(auth.company_id) as session:
        stmt = (
            select(Announcement, rank_expr)
            .where(
                Announcement.deleted_at.is_(None),
                Announcement.search_vector.op("@@")(ts_query),
            )
            .order_by(rank_expr.desc(), Announcement.created_at.desc())
            .limit(limit)
        )
        if not is_hr_plus:
            caller_dept_id = (
                await session.execute(
                    select(EmployeeProfile.department_id).where(
                        EmployeeProfile.user_id == auth.user_id
                    )
                )
            ).scalar_one_or_none()
            if caller_dept_id is not None:
                stmt = stmt.where(
                    or_(
                        Announcement.department_id.is_(None),
                        Announcement.department_id == caller_dept_id,
                    )
                )
            else:
                stmt = stmt.where(Announcement.department_id.is_(None))

        rows = (await session.execute(stmt)).all()
        return [
            AnnouncementSearchItem(
                **_to_response(row[0]).model_dump(),
                rank=round(float(row[1]), 4),
            )
            for row in rows
        ]


@router.post(
    "",
    response_model=AnnouncementResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create announcement (Manager=own dept only, HR+=all) & invalidate cache",
)
async def create_announcement(
    payload: AnnouncementCreateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("announcement:write"))],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
) -> AnnouncementResponse:
    perms = await get_permissions_for_role(auth.role, redis_client=redis_client)
    is_hr_plus = "leave:read_all" in perms

    async with tenant_db_session(auth.company_id) as session:
        target_dept = payload.department_id
        if not is_hr_plus:
            caller_dept = (
                await session.execute(
                    select(EmployeeProfile.department_id).where(
                        EmployeeProfile.user_id == auth.user_id
                    )
                )
            ).scalar_one_or_none()
            if caller_dept is None or target_dept != caller_dept:
                raise ForbiddenError(
                    "Managers can only post announcements targeted to their own department."
                )

        if target_dept is not None:
            dept_ok = (
                await session.execute(
                    select(Department.id).where(
                        Department.id == target_dept,
                        Department.deleted_at.is_(None),
                    )
                )
            ).scalar_one_or_none()
            if dept_ok is None:
                raise NotFoundError("Department not found.")

        ann = Announcement(
            id=uuid.uuid4(),
            company_id=auth.company_id,
            author_id=auth.user_id,
            department_id=target_dept,
            title=payload.title.strip(),
            body=payload.body.strip(),
            is_pinned=payload.is_pinned if is_hr_plus else False,
        )
        session.add(ann)
        await session.flush()

        await record_audit_event(
            session,
            company_id=auth.company_id,
            actor_user_id=auth.user_id,
            action="announcement.created",
            resource_type="announcement",
            resource_id=ann.id,
            metadata={"department_id": str(target_dept) if target_dept else None},
            ip_address=client_ip(request),
            request_id=getattr(request.state, "request_id", None),
        )
        resp = _to_response(ann)

    await _invalidate_feed_cache(redis_client, auth.company_id)
    return resp


@router.patch(
    "/{announcement_id}",
    response_model=AnnouncementResponse,
    summary="Update announcement & invalidate cache",
)
async def update_announcement(
    announcement_id: uuid.UUID,
    payload: AnnouncementUpdateRequest,
    auth: Annotated[AuthContext, Depends(require_permissions("announcement:write"))],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
) -> AnnouncementResponse:
    perms = await get_permissions_for_role(auth.role, redis_client=redis_client)
    is_hr_plus = "leave:read_all" in perms

    async with tenant_db_session(auth.company_id) as session:
        ann = (
            await session.execute(
                select(Announcement)
                .where(Announcement.id == announcement_id, Announcement.deleted_at.is_(None))
                .with_for_update()
            )
        ).scalar_one_or_none()
        if ann is None:
            raise NotFoundError("Announcement not found.")
        if not is_hr_plus and ann.author_id != auth.user_id:
            raise ForbiddenError("Managers can only edit their own announcements.")

        if payload.title is not None:
            ann.title = payload.title.strip()
        if payload.body is not None:
            ann.body = payload.body.strip()
        if payload.is_pinned is not None and is_hr_plus:
            ann.is_pinned = payload.is_pinned
        await session.flush()
        resp = _to_response(ann)

    await _invalidate_feed_cache(redis_client, auth.company_id)
    return resp


@router.delete(
    "/{announcement_id}",
    response_model=dict[str, str],
    summary="Soft-delete announcement & invalidate cache",
)
async def delete_announcement(
    announcement_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_permissions("announcement:write"))],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
) -> dict[str, str]:
    perms = await get_permissions_for_role(auth.role, redis_client=redis_client)
    is_hr_plus = "leave:read_all" in perms
    now = datetime.now(UTC)

    async with tenant_db_session(auth.company_id) as session:
        ann = (
            await session.execute(
                select(Announcement)
                .where(Announcement.id == announcement_id, Announcement.deleted_at.is_(None))
                .with_for_update()
            )
        ).scalar_one_or_none()
        if ann is None:
            raise NotFoundError("Announcement not found.")
        if not is_hr_plus and ann.author_id != auth.user_id:
            raise ForbiddenError("Managers can only delete their own announcements.")
        ann.deleted_at = now

    await _invalidate_feed_cache(redis_client, auth.company_id)
    return {"message": "Announcement deleted."}
