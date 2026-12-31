"""Cloudinary direct signed upload endpoints (/api/v1/media) — zero API RAM bottleneck."""

from __future__ import annotations

import time
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from redis.asyncio import Redis
from sqlalchemy import and_, or_, select
from sqlalchemy.exc import IntegrityError

from app.core.config import Settings, get_settings
from app.core.exceptions import (
    BadRequestError,
    ConflictError,
    ForbiddenError,
    ServiceUnavailableError,
)
from app.core.pagination import CursorPage, decode_cursor, encode_cursor
from app.core.rate_limit import enforce_rate_limit
from app.core.security import sign_hmac_sha256, verify_hmac_sha256
from app.db.redis import tenant_key
from app.db.session import tenant_db_session
from app.modules.auth.dependencies import AuthContext, get_current_auth, get_optional_redis
from app.modules.media.models import MediaFile
from app.modules.rbac.service import get_permissions_for_role

router = APIRouter(prefix="/media", tags=["Cloud Media"])

ALLOWED_MIME_TYPES: dict[str, frozenset[str]] = {
    "avatar": frozenset({"image/jpeg", "image/png", "image/webp"}),
    "company_logo": frozenset({"image/jpeg", "image/png", "image/webp", "image/svg+xml"}),
    "announcement": frozenset({"image/jpeg", "image/png", "image/webp", "application/pdf"}),
    "hr_doc": frozenset({"image/jpeg", "image/png", "application/pdf"}),
}


class UploadSignatureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    purpose: str = Field(pattern="^(avatar|company_logo|announcement|hr_doc)$")
    mime_type: str = Field(min_length=3, max_length=120)
    size_bytes: int = Field(gt=0)


class UploadSignatureResponse(BaseModel):
    cloud_name: str
    api_key: str
    folder: str
    public_id: str
    timestamp: int
    signature: str
    ticket_signature: str
    upload_url: str


class MediaConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    purpose: str = Field(pattern="^(avatar|company_logo|announcement|hr_doc)$")
    public_id: str = Field(min_length=5, max_length=255)
    timestamp: int
    ticket_signature: str = Field(min_length=32, max_length=128)
    url: str = Field(min_length=8, max_length=1024)
    mime_type: str = Field(min_length=3, max_length=120)
    size_bytes: int = Field(gt=0)
    resource_type: str = Field(default="image", pattern="^(image|raw|video)$")


class MediaFileResponse(BaseModel):
    id: uuid.UUID
    purpose: str
    public_id: str
    url: str
    optimized_url: str
    mime_type: str
    size_bytes: int
    is_attached: bool
    created_at: str


def _optimized_delivery_url(url: str, resource_type: str) -> str:
    if resource_type == "image" and "/upload/" in url and "/f_auto,q_auto/" not in url:
        return url.replace("/upload/", "/upload/f_auto,q_auto/", 1)
    return url


def _ticket_message(
    *,
    company_id: uuid.UUID,
    purpose: str,
    public_id: str,
    timestamp: int,
    mime_type: str,
    size_bytes: int,
) -> str:
    return f"{company_id}:{purpose}:{public_id}:{timestamp}:{mime_type}:{size_bytes}"


def _require_signing_secret(settings: Settings) -> bytes:
    secret = settings.CLOUDINARY_API_SECRET.get_secret_value()
    if not secret:
        raise ServiceUnavailableError(
            "Cloudinary upload credentials are not configured.",
            slug="media-not-configured",
        )
    return secret.encode("utf-8")


@router.post(
    "/upload-signature",
    response_model=UploadSignatureResponse,
    summary="Issue short-lived HMAC ticket for direct Cloudinary upload (20/min)",
)
async def request_upload_signature(
    payload: UploadSignatureRequest,
    _request: Request,
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    settings: Annotated[Settings, Depends(get_settings)],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
) -> UploadSignatureResponse:
    rl_key = tenant_key(
        auth.company_id,
        "rl",
        "media_sig",
        str(auth.user_id),
        prefix=settings.REDIS_KEY_PREFIX,
    )
    await enforce_rate_limit(
        redis_client,
        enabled=settings.RATE_LIMIT_ENABLED,
        key=rl_key,
        limit=20,
        window_seconds=60,
    )

    if payload.purpose in ("company_logo", "hr_doc"):
        perms = await get_permissions_for_role(auth.role, redis_client=redis_client)
        needed = "company:write" if payload.purpose == "company_logo" else "employee:write"
        if needed not in perms:
            raise ForbiddenError(f"Missing permission '{needed}' for {payload.purpose} uploads.")

    allowed = ALLOWED_MIME_TYPES[payload.purpose]
    if payload.mime_type not in allowed:
        raise BadRequestError(
            f"MIME type '{payload.mime_type}' is not allowed for '{payload.purpose}'.",
            slug="invalid-mime-type",
        )
    if payload.size_bytes > settings.MEDIA_MAX_BYTES:
        raise BadRequestError(
            f"File exceeds maximum size of {settings.MEDIA_MAX_BYTES} bytes.",
            slug="file-too-large",
        )

    signing_secret = _require_signing_secret(settings)
    timestamp = int(time.time())
    folder = f"veltro/{auth.company_id}/{payload.purpose}"
    public_id = f"{folder}/{uuid.uuid4()}"

    # Cloudinary upload param signature (sorted params signed w/ HMAC-SHA256)
    cloud_sig = sign_hmac_sha256(
        signing_secret,
        f"folder={folder}&public_id={public_id}&timestamp={timestamp}",
    )
    ticket_sig = sign_hmac_sha256(
        signing_secret,
        _ticket_message(
            company_id=auth.company_id,
            purpose=payload.purpose,
            public_id=public_id,
            timestamp=timestamp,
            mime_type=payload.mime_type,
            size_bytes=payload.size_bytes,
        ),
    )
    cloud_name = settings.CLOUDINARY_CLOUD_NAME or "demo"
    return UploadSignatureResponse(
        cloud_name=cloud_name,
        api_key=settings.CLOUDINARY_API_KEY,
        folder=folder,
        public_id=public_id,
        timestamp=timestamp,
        signature=cloud_sig,
        ticket_signature=ticket_sig,
        upload_url=f"https://api.cloudinary.com/v1_1/{cloud_name}/auto/upload",
    )


@router.post(
    "/confirm",
    response_model=MediaFileResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Verify upload ticket HMAC & persist tenant-scoped media metadata",
)
async def confirm_upload(
    payload: MediaConfirmRequest,
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> MediaFileResponse:
    # Tenant namespace guard: impossible to attach another startup's public_id
    expected_prefix = f"veltro/{auth.company_id}/{payload.purpose}/"
    if not payload.public_id.startswith(expected_prefix):
        raise ForbiddenError(
            "public_id does not belong to your company namespace.",
            slug="invalid-media-namespace",
        )

    now_ts = int(time.time())
    if abs(now_ts - payload.timestamp) > settings.MEDIA_SIGNATURE_TTL_SECONDS:
        raise BadRequestError("Upload ticket has expired.", slug="upload-ticket-expired")

    signing_secret = _require_signing_secret(settings)
    msg = _ticket_message(
        company_id=auth.company_id,
        purpose=payload.purpose,
        public_id=payload.public_id,
        timestamp=payload.timestamp,
        mime_type=payload.mime_type,
        size_bytes=payload.size_bytes,
    )
    if not verify_hmac_sha256(signing_secret, msg, payload.ticket_signature):
        raise ForbiddenError("Invalid upload ticket signature.", slug="invalid-upload-signature")

    try:
        async with tenant_db_session(auth.company_id) as session:
            media = MediaFile(
                id=uuid.uuid4(),
                company_id=auth.company_id,
                uploaded_by_id=auth.user_id,
                purpose=payload.purpose,
                public_id=payload.public_id,
                url=payload.url,
                resource_type=payload.resource_type,
                mime_type=payload.mime_type,
                size_bytes=payload.size_bytes,
                is_attached=True,
            )
            session.add(media)
            await session.flush()
            return MediaFileResponse(
                id=media.id,
                purpose=media.purpose,
                public_id=media.public_id,
                url=media.url,
                optimized_url=_optimized_delivery_url(media.url, media.resource_type),
                mime_type=media.mime_type,
                size_bytes=media.size_bytes,
                is_attached=media.is_attached,
                created_at=media.created_at.isoformat(),
            )
    except IntegrityError as exc:
        raise ConflictError("Media asset has already been confirmed.") from exc


@router.get("", response_model=CursorPage[MediaFileResponse], summary="List company media assets")
async def list_media(
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    cursor: Annotated[str | None, Query()] = None,
) -> CursorPage[MediaFileResponse]:
    async with tenant_db_session(auth.company_id) as session:
        stmt = select(MediaFile)
        if cursor:
            c_ts, c_id = decode_cursor(cursor)
            stmt = stmt.where(
                or_(
                    MediaFile.created_at < c_ts,
                    and_(MediaFile.created_at == c_ts, MediaFile.id < c_id),
                )
            )
        stmt = stmt.order_by(MediaFile.created_at.desc(), MediaFile.id.desc()).limit(limit + 1)
        rows = list((await session.execute(stmt)).scalars().all())
        has_more = len(rows) > limit
        page_rows = rows[:limit]
        next_cursor = (
            encode_cursor(page_rows[-1].created_at, page_rows[-1].id)
            if has_more and page_rows
            else None
        )
        items = [
            MediaFileResponse(
                id=m.id,
                purpose=m.purpose,
                public_id=m.public_id,
                url=m.url,
                optimized_url=_optimized_delivery_url(m.url, m.resource_type),
                mime_type=m.mime_type,
                size_bytes=m.size_bytes,
                is_attached=m.is_attached,
                created_at=m.created_at.isoformat(),
            )
            for m in page_rows
        ]
        return CursorPage(items=items, next_cursor=next_cursor, has_more=has_more, limit=limit)
