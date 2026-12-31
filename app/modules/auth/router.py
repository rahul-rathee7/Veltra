"""Thin HTTP router for /api/v1/auth endpoints (cookies, CSRF, rate limits & OpenAPI)."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from redis.asyncio import Redis

from app.core.config import Settings, get_settings
from app.core.email import EmailSender
from app.core.security import FieldCipher, PasswordService, TokenSigner
from app.db.session import get_session_factory
from app.modules.auth.dependencies import (
    AuthContext,
    check_auth_rate_limit,
    client_ip,
    get_current_auth,
    get_email_sender,
    get_field_cipher,
    get_optional_redis,
    get_password_service,
    get_token_signer,
    verify_csrf_and_origin,
)
from app.modules.auth.repository import AuthRepository
from app.modules.auth.schemas import (
    AuthTokenResponse,
    ForgotPasswordRequest,
    LoginRequest,
    MessageResponse,
    MfaChallengeResponse,
    MfaVerifyRequest,
    ResetPasswordRequest,
    SessionItem,
    SignupRequest,
    TwoFactorDisableRequest,
    TwoFactorEnableRequest,
    TwoFactorEnableResponse,
    TwoFactorSetupResponse,
    UserSummary,
    VerifyEmailRequest,
)
from app.modules.auth.service import AuthService, IssuedAuthResult

router = APIRouter(prefix="/auth", tags=["Auth & 2FA"])


def get_auth_service(
    settings: Annotated[Settings, Depends(get_settings)],
    passwords: Annotated[PasswordService, Depends(get_password_service)],
    signer: Annotated[TokenSigner, Depends(get_token_signer)],
    cipher: Annotated[FieldCipher, Depends(get_field_cipher)],
    email_sender: Annotated[EmailSender, Depends(get_email_sender)],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
) -> AuthService:
    return AuthService(
        settings=settings,
        session_factory=get_session_factory(),
        repo=AuthRepository(),
        passwords=passwords,
        tokens=signer,
        cipher=cipher,
        email_sender=email_sender,
        redis_client=redis_client,
    )


def _set_auth_cookies(response: Response, result: IssuedAuthResult, settings: Settings) -> None:
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=result.refresh_token,
        max_age=settings.REFRESH_TOKEN_TTL_SECONDS,
        httponly=True,
        secure=settings.cookie_secure_effective,
        samesite="lax",
        path=f"{settings.API_V1_PREFIX}/auth",
        domain=settings.COOKIE_DOMAIN,
    )
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=result.csrf_token,
        max_age=settings.REFRESH_TOKEN_TTL_SECONDS,
        httponly=False,  # Intentionally readable by SPA for double-submit X-CSRF-Token header
        secure=settings.cookie_secure_effective,
        samesite="lax",
        path="/",
        domain=settings.COOKIE_DOMAIN,
    )


def _clear_auth_cookies(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        path=f"{settings.API_V1_PREFIX}/auth",
        domain=settings.COOKIE_DOMAIN,
    )
    response.delete_cookie(
        key=settings.CSRF_COOKIE_NAME,
        path="/",
        domain=settings.COOKIE_DOMAIN,
    )


@router.post(
    "/signup",
    response_model=AuthTokenResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new startup company and Owner account",
)
async def signup(
    payload: SignupRequest,
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> AuthTokenResponse:
    await check_auth_rate_limit(
        request,
        settings=settings,
        redis_client=redis_client,
        bucket="signup",
        limit=5,
        window_seconds=60,
        identifier=payload.email,
    )
    result = await service.signup(
        payload,
        user_agent=request.headers.get("user-agent"),
        ip_address=client_ip(request),
    )
    _set_auth_cookies(response, result, settings)
    return result.response


@router.post(
    "/login",
    response_model=AuthTokenResponse | MfaChallengeResponse,
    summary="Authenticate with email and password (or receive MFA challenge)",
)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> AuthTokenResponse | MfaChallengeResponse:
    await check_auth_rate_limit(
        request,
        settings=settings,
        redis_client=redis_client,
        bucket="login",
        limit=5,
        window_seconds=60,
        identifier=payload.email,
    )
    result = await service.login(
        payload,
        user_agent=request.headers.get("user-agent"),
        ip_address=client_ip(request),
    )
    if isinstance(result, MfaChallengeResponse):
        return result
    _set_auth_cookies(response, result, settings)
    return result.response


@router.post(
    "/2fa/verify",
    response_model=AuthTokenResponse,
    summary="Complete login using 6-digit TOTP code or single-use backup code",
)
async def verify_2fa(
    payload: MfaVerifyRequest,
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> AuthTokenResponse:
    await check_auth_rate_limit(
        request,
        settings=settings,
        redis_client=redis_client,
        bucket="2fa_verify",
        limit=5,
        window_seconds=300,
    )
    result = await service.verify_mfa_login(
        payload,
        user_agent=request.headers.get("user-agent"),
        ip_address=client_ip(request),
    )
    _set_auth_cookies(response, result, settings)
    return result.response


@router.post(
    "/refresh",
    response_model=AuthTokenResponse,
    summary="Rotate HttpOnly refresh cookie with reuse detection (CSRF protected)",
)
async def refresh_tokens(
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> AuthTokenResponse:
    verify_csrf_and_origin(request, settings)
    await check_auth_rate_limit(
        request,
        settings=settings,
        redis_client=redis_client,
        bucket="refresh",
        limit=20,
        window_seconds=60,
    )
    result = await service.refresh(
        request.cookies.get(settings.REFRESH_COOKIE_NAME),
        user_agent=request.headers.get("user-agent"),
        ip_address=client_ip(request),
    )
    _set_auth_cookies(response, result, settings)
    return result.response


@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="Revoke current refresh session and clear auth cookies (CSRF protected)",
)
async def logout(
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> MessageResponse:
    verify_csrf_and_origin(request, settings)
    await service.logout(request.cookies.get(settings.REFRESH_COOKIE_NAME))
    _clear_auth_cookies(response, settings)
    return MessageResponse(message="Signed out successfully.")


@router.post(
    "/verify-email",
    response_model=MessageResponse,
    summary="Confirm account email using one-time verification token",
)
async def verify_email(
    payload: VerifyEmailRequest,
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> MessageResponse:
    await service.verify_email(payload.token)
    return MessageResponse(message="Email verified successfully.")


@router.post(
    "/forgot-password",
    response_model=MessageResponse,
    summary="Request password reset email (enumeration-safe generic response)",
)
async def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> MessageResponse:
    await check_auth_rate_limit(
        request,
        settings=settings,
        redis_client=redis_client,
        bucket="forgot_password",
        limit=3,
        window_seconds=900,
        identifier=payload.email,
    )
    await service.forgot_password(payload.email)
    return MessageResponse(
        message="If an account exists for that email, a reset link has been sent."
    )


@router.post(
    "/reset-password",
    response_model=MessageResponse,
    summary="Reset password with one-time token and revoke all active sessions",
)
async def reset_password(
    payload: ResetPasswordRequest,
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> MessageResponse:
    await service.reset_password(payload)
    return MessageResponse(message="Password updated. All active sessions have been revoked.")


@router.post(
    "/2fa/setup",
    response_model=TwoFactorSetupResponse,
    summary="Generate encrypted TOTP secret and SVG QR code for 2FA enrollment",
)
async def setup_2fa(
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> TwoFactorSetupResponse:
    return await service.setup_2fa(auth)


@router.post(
    "/2fa/enable",
    response_model=TwoFactorEnableResponse,
    summary="Confirm TOTP code, enable 2FA, and issue 8 single-use backup codes",
)
async def enable_2fa(
    payload: TwoFactorEnableRequest,
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> TwoFactorEnableResponse:
    return await service.enable_2fa(auth, payload)


@router.post(
    "/2fa/disable",
    response_model=MessageResponse,
    summary="Disable TOTP 2FA (requires current password + TOTP/backup code)",
)
async def disable_2fa(
    payload: TwoFactorDisableRequest,
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> MessageResponse:
    await service.disable_2fa(auth, payload)
    return MessageResponse(message="Two-factor authentication disabled.")


@router.get("/me", response_model=UserSummary, summary="Return authenticated user profile summary")
async def get_me(
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> UserSummary:
    return await service.get_me(auth)


@router.get(
    "/sessions",
    response_model=list[SessionItem],
    summary="List active device sessions for the authenticated user",
)
async def list_sessions(
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> list[SessionItem]:
    return await service.list_sessions(auth)


@router.delete(
    "/sessions/{session_id}",
    response_model=MessageResponse,
    summary="Revoke a single active device session",
)
async def revoke_session(
    session_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> MessageResponse:
    await service.revoke_session(auth, session_id)
    return MessageResponse(message="Session revoked.")


@router.delete(
    "/sessions",
    response_model=MessageResponse,
    summary="Sign out from all active devices",
)
async def revoke_all_sessions(
    response: Response,
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    settings: Annotated[Settings, Depends(get_settings)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> MessageResponse:
    count = await service.revoke_all_sessions(auth)
    _clear_auth_cookies(response, settings)
    return MessageResponse(message=f"Revoked {count} active session(s).")
