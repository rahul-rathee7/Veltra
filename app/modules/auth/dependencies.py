"""Auth FastAPI dependencies: Ed25519 JWT verification, Redis revocation check & CSRF guard."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Annotated

import structlog
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from redis.asyncio import Redis

from app.core.config import Settings, get_settings
from app.core.email import EmailSender, SMTPEmailSender
from app.core.exceptions import ForbiddenError, UnauthorizedError
from app.core.rate_limit import enforce_rate_limit
from app.core.security import (
    FieldCipher,
    PasswordService,
    TokenError,
    TokenSigner,
    sha256_hex,
    verify_csrf_token,
)
from app.db.redis import get_redis, global_key, tenant_key

logger = structlog.get_logger(__name__)
_bearer = HTTPBearer(auto_error=False)
_password_service_singleton = PasswordService()


@dataclass(frozen=True)
class AuthContext:
    """Verified identity context derived strictly from a validated Ed25519 access JWT."""

    user_id: uuid.UUID
    company_id: uuid.UUID
    role: str
    session_id: uuid.UUID


def get_password_service() -> PasswordService:
    return _password_service_singleton


def get_token_signer(settings: Annotated[Settings, Depends(get_settings)]) -> TokenSigner:
    return TokenSigner.from_settings(settings)


def get_field_cipher(settings: Annotated[Settings, Depends(get_settings)]) -> FieldCipher:
    return FieldCipher.from_settings(settings)


def get_email_sender(settings: Annotated[Settings, Depends(get_settings)]) -> EmailSender:
    return SMTPEmailSender.from_settings(settings)


def get_optional_redis() -> Redis | None:
    try:
        return get_redis()
    except RuntimeError:
        return None


def revoked_session_key(company_id: uuid.UUID, session_id: uuid.UUID) -> str:
    return tenant_key(company_id, "sess_rev", str(session_id))


def client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    if request.client is not None:
        return request.client.host[:64]
    return "unknown"


async def is_session_revoked(
    redis_client: Redis | None,
    company_id: uuid.UUID,
    session_id: uuid.UUID,
) -> bool:
    if redis_client is None:
        return False
    try:
        return bool(await redis_client.exists(revoked_session_key(company_id, session_id)))
    except Exception:
        return False


async def mark_sessions_revoked(
    redis_client: Redis | None,
    company_id: uuid.UUID,
    session_ids: list[uuid.UUID],
    ttl_seconds: int,
) -> None:
    if redis_client is None or not session_ids:
        return
    try:
        pipe = redis_client.pipeline(transaction=False)
        for sid in session_ids:
            pipe.setex(revoked_session_key(company_id, sid), ttl_seconds, "1")
        await pipe.execute()
    except Exception as exc:
        logger.warning("session_revocation_cache_failed", error=type(exc).__name__)


async def get_current_auth(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    signer: Annotated[TokenSigner, Depends(get_token_signer)],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
) -> AuthContext:
    """Validate Ed25519 access JWT and confirm session has not been revoked in Redis."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise UnauthorizedError("Missing Bearer access token.")
    try:
        claims = signer.verify_access_token(credentials.credentials)
    except TokenError as exc:
        raise UnauthorizedError(str(exc)) from exc

    if await is_session_revoked(redis_client, claims.company_id, claims.session_id):
        raise UnauthorizedError("Session has been revoked.")

    structlog.contextvars.bind_contextvars(
        tenant_id=str(claims.company_id),
        actor_id=str(claims.user_id),
    )
    return AuthContext(
        user_id=claims.user_id,
        company_id=claims.company_id,
        role=claims.role,
        session_id=claims.session_id,
    )


def verify_csrf_and_origin(request: Request, settings: Settings) -> None:
    """Require double-submit CSRF cookie==header + allowed Origin on cookie mutations."""
    origin = request.headers.get("origin")
    if origin and origin not in settings.CORS_ORIGINS:
        raise ForbiddenError("Cross-origin request denied.")

    cookie_token = request.cookies.get(settings.CSRF_COOKIE_NAME)
    header_token = request.headers.get("x-csrf-token")
    if not verify_csrf_token(
        settings.CSRF_SECRET_KEY.get_secret_value(),
        cookie_token,
        header_token,
    ):
        raise ForbiddenError("Invalid or missing CSRF token.", slug="csrf-invalid")


async def check_auth_rate_limit(
    request: Request,
    *,
    settings: Settings,
    redis_client: Redis | None,
    bucket: str,
    limit: int,
    window_seconds: int,
    identifier: str | None = None,
) -> None:
    ip_hash = sha256_hex(client_ip(request))[:16]
    parts = ["rl", bucket, ip_hash]
    if identifier:
        parts.append(sha256_hex(identifier)[:16])
    key = global_key(*parts, prefix=settings.REDIS_KEY_PREFIX)
    await enforce_rate_limit(
        redis_client,
        enabled=settings.RATE_LIMIT_ENABLED,
        key=key,
        limit=limit,
        window_seconds=window_seconds,
    )
