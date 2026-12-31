"""Auth domain service: signup, login, lockout, rotation+reuse detection, 2FA & sessions."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import structlog
from redis.asyncio import Redis
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.email import EmailSender, OutboundEmail
from app.core.exceptions import (
    BadRequestError,
    ConflictError,
    NotFoundError,
    UnauthorizedError,
)
from app.core.security import (
    FieldCipher,
    PasswordService,
    TokenError,
    TokenSigner,
    build_totp_qr_svg_data_uri,
    build_totp_uri,
    generate_backup_codes,
    generate_csrf_token,
    generate_opaque_token,
    generate_totp_secret,
    normalize_backup_code,
    sha256_hex,
    verify_totp_code,
)
from app.db.session import public_db_session, set_tenant_context, tenant_db_session
from app.modules.auth.dependencies import AuthContext, mark_sessions_revoked
from app.modules.auth.models import Company, EmailToken, RefreshSession, User
from app.modules.auth.repository import AuthRepository
from app.modules.auth.schemas import (
    AuthTokenResponse,
    LoginRequest,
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
)

logger = structlog.get_logger(__name__)

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slugify(name: str) -> str:
    slug = _SLUG_RE.sub("-", name.lower()).strip("-")
    return slug[:90] or "company"


def _user_summary(user: User) -> UserSummary:
    return UserSummary(
        id=user.id,
        company_id=user.company_id,
        email=user.email,
        full_name=user.full_name,
        role=user.role.name,
        email_verified=user.email_verified_at is not None,
        totp_enabled=user.totp_enabled,
    )


@dataclass(frozen=True)
class IssuedAuthResult:
    response: AuthTokenResponse
    refresh_token: str
    csrf_token: str


class AuthService:
    """Owns transaction boundaries, cryptography, session lifecycle, and email triggers."""

    def __init__(
        self,
        *,
        settings: Settings,
        session_factory: async_sessionmaker[AsyncSession],
        repo: AuthRepository,
        passwords: PasswordService,
        tokens: TokenSigner,
        cipher: FieldCipher,
        email_sender: EmailSender,
        redis_client: Redis | None = None,
    ) -> None:
        self._settings = settings
        self._session_factory = session_factory
        self._repo = repo
        self._passwords = passwords
        self._tokens = tokens
        self._cipher = cipher
        self._email = email_sender
        self._redis = redis_client

    async def _mint_token_pair(
        self,
        session: AsyncSession,
        *,
        user: User,
        family_id: uuid.UUID | None = None,
        user_agent: str | None = None,
        ip_address: str | None = None,
    ) -> tuple[IssuedAuthResult, RefreshSession]:
        now = datetime.now(UTC)
        refresh_plain = generate_opaque_token(32)
        csrf_token = generate_csrf_token(self._settings.CSRF_SECRET_KEY.get_secret_value())
        refresh_row = RefreshSession(
            id=uuid.uuid4(),
            company_id=user.company_id,
            user_id=user.id,
            family_id=family_id if family_id is not None else uuid.uuid4(),
            token_hash=sha256_hex(refresh_plain),
            user_agent=user_agent[:512] if user_agent else None,
            ip_address=ip_address[:64] if ip_address else None,
            created_at=now,
            last_used_at=now,
            expires_at=now + timedelta(seconds=self._settings.REFRESH_TOKEN_TTL_SECONDS),
        )
        await self._repo.create_refresh_session(session, refresh_row)

        access_token = self._tokens.create_access_token(
            user_id=user.id,
            company_id=user.company_id,
            role=user.role.name,
            session_id=refresh_row.id,
            ttl_seconds=self._settings.ACCESS_TOKEN_TTL_SECONDS,
        )
        return (
            IssuedAuthResult(
                response=AuthTokenResponse(
                    access_token=access_token,
                    expires_in=self._settings.ACCESS_TOKEN_TTL_SECONDS,
                    user=_user_summary(user),
                ),
                refresh_token=refresh_plain,
                csrf_token=csrf_token,
            ),
            refresh_row,
        )

    async def signup(
        self,
        payload: SignupRequest,
        *,
        user_agent: str | None,
        ip_address: str | None,
    ) -> IssuedAuthResult:
        password_hash = self._passwords.hash(payload.password)
        verify_plain = generate_opaque_token(32)
        now = datetime.now(UTC)

        try:
            async with public_db_session(session_factory=self._session_factory) as session:
                owner_role = await self._repo.get_role_by_name(session, "owner")
                if owner_role is None:
                    raise RuntimeError("Seeded 'owner' role missing. Run Alembic migrations.")

                base_slug = _slugify(payload.company_name)
                slug = base_slug
                if await self._repo.company_slug_exists(session, slug):
                    slug = f"{base_slug}-{uuid.uuid4().hex[:6]}"

                company = await self._repo.create_company(
                    session,
                    Company(name=payload.company_name, slug=slug, status="active", settings={}),
                )
                # Immediately bind transaction to the newly created company under RLS
                await set_tenant_context(session, company.id)

                user = User(
                    id=uuid.uuid4(),
                    company_id=company.id,
                    email=payload.email,
                    full_name=payload.full_name,
                    password_hash=password_hash,
                    role_id=owner_role.id,
                    role=owner_role,
                    last_login_at=now,
                )
                await self._repo.create_user(session, user)

                await self._repo.create_email_token(
                    session,
                    EmailToken(
                        company_id=company.id,
                        user_id=user.id,
                        purpose="verify_email",
                        token_hash=sha256_hex(verify_plain),
                        expires_at=now + timedelta(seconds=self._settings.EMAIL_VERIFY_TTL_SECONDS),
                    ),
                )
                issued, _ = await self._mint_token_pair(
                    session,
                    user=user,
                    user_agent=user_agent,
                    ip_address=ip_address,
                )
        except IntegrityError as exc:
            # Global UNIQUE(email) — 1 email = 1 startup
            raise ConflictError(
                "An account with this email already exists.",
                slug="email-already-exists",
                title="Email Already Registered",
            ) from exc

        verify_link = f"{self._settings.FRONTEND_URL.rstrip('/')}/verify-email?token={verify_plain}"
        await self._email.send(
            OutboundEmail(
                to=payload.email,
                subject="Verify your Veltro email address",
                text_body=(
                    f"Welcome to {payload.company_name} on Veltro!\n\nVerify: {verify_link}\n"
                ),
            )
        )
        return issued

    async def login(
        self,
        payload: LoginRequest,
        *,
        user_agent: str | None,
        ip_address: str | None,
    ) -> IssuedAuthResult | MfaChallengeResponse:
        now = datetime.now(UTC)
        error_to_raise: UnauthorizedError | None = None
        mfa_response: MfaChallengeResponse | None = None
        issued: IssuedAuthResult | None = None

        async with public_db_session(session_factory=self._session_factory) as session:
            user = await self._repo.find_user_for_login(session, payload.email)
            if user is None:
                # Constant-shape Argon2id check prevents timing-based email enumeration
                self._passwords.verify_dummy(payload.password)
                raise UnauthorizedError("Invalid email or password.")

            # Switch immediately to strict tenant context once company_id is resolved
            await set_tenant_context(session, user.company_id)

            if not user.is_active:
                self._passwords.verify_dummy(payload.password)
                raise UnauthorizedError("Invalid email or password.")

            if user.locked_until is not None and user.locked_until > now:
                error_to_raise = UnauthorizedError(
                    "Account is temporarily locked due to repeated failed attempts.",
                    slug="account-locked",
                    title="Account Temporarily Locked",
                )
            elif not self._passwords.verify(user.password_hash, payload.password):
                user.failed_login_attempts += 1
                if user.failed_login_attempts >= self._settings.LOGIN_MAX_ATTEMPTS:
                    user.locked_until = now + timedelta(
                        seconds=self._settings.LOGIN_LOCKOUT_SECONDS
                    )
                    user.failed_login_attempts = 0
                # Commit counter/lockout BEFORE raising below
                error_to_raise = UnauthorizedError("Invalid email or password.")
            else:
                # Valid credentials: clear lockout & transparently rehash if params upgraded
                user.failed_login_attempts = 0
                user.locked_until = None
                if self._passwords.needs_rehash(user.password_hash):
                    user.password_hash = self._passwords.hash(payload.password)

                if user.totp_enabled:
                    mfa_token = self._tokens.create_mfa_challenge_token(
                        user_id=user.id,
                        company_id=user.company_id,
                        ttl_seconds=self._settings.MFA_CHALLENGE_TTL_SECONDS,
                    )
                    mfa_response = MfaChallengeResponse(
                        mfa_token=mfa_token,
                        expires_in=self._settings.MFA_CHALLENGE_TTL_SECONDS,
                    )
                else:
                    user.last_login_at = now
                    issued, _ = await self._mint_token_pair(
                        session,
                        user=user,
                        user_agent=user_agent,
                        ip_address=ip_address,
                    )

        if error_to_raise is not None:
            raise error_to_raise
        if mfa_response is not None:
            return mfa_response
        assert issued is not None
        return issued

    async def _verify_totp_or_backup(
        self,
        session: AsyncSession,
        *,
        user: User,
        code: str,
        now: datetime,
    ) -> bool:
        if not user.totp_secret_enc:
            return False
        secret = self._cipher.decrypt(
            user.totp_secret_enc,
            associated_data=f"totp:{user.id}".encode("ascii"),
        )
        ok, matched_step = verify_totp_code(
            secret,
            code,
            last_used_step=user.totp_last_step,
        )
        if ok and matched_step is not None:
            user.totp_last_step = matched_step
            return True

        # Fall back to single-use SHA-256-hashed backup recovery code
        normalized = normalize_backup_code(code)
        if len(normalized) == 8:
            recovery = await self._repo.find_unused_recovery_code(
                session,
                user_id=user.id,
                code_hash=sha256_hex(normalized),
            )
            if recovery is not None:
                recovery.used_at = now
                return True
        return False

    async def verify_mfa_login(
        self,
        payload: MfaVerifyRequest,
        *,
        user_agent: str | None,
        ip_address: str | None,
    ) -> IssuedAuthResult:
        try:
            claims = self._tokens.verify_mfa_challenge_token(payload.mfa_token)
        except TokenError as exc:
            raise UnauthorizedError(str(exc), slug="invalid-mfa-token") from exc

        now = datetime.now(UTC)
        error_to_raise: UnauthorizedError | None = None
        issued: IssuedAuthResult | None = None

        async with tenant_db_session(
            claims.company_id,
            session_factory=self._session_factory,
        ) as session:
            user = await self._repo.get_user_by_id(session, claims.user_id)
            if user is None or not user.is_active or not user.totp_enabled:
                raise UnauthorizedError("Invalid MFA challenge.", slug="invalid-mfa-token")

            verified = await self._verify_totp_or_backup(
                session, user=user, code=payload.code, now=now
            )
            if not verified:
                error_to_raise = UnauthorizedError(
                    "Invalid or already-used verification code.",
                    slug="invalid-2fa-code",
                )
            else:
                user.last_login_at = now
                issued, _ = await self._mint_token_pair(
                    session,
                    user=user,
                    user_agent=user_agent,
                    ip_address=ip_address,
                )

        if error_to_raise is not None:
            raise error_to_raise
        assert issued is not None
        return issued

    async def refresh(
        self,
        refresh_token: str | None,
        *,
        user_agent: str | None,
        ip_address: str | None,
    ) -> IssuedAuthResult:
        if not refresh_token:
            raise UnauthorizedError("Missing refresh cookie.")

        token_hash = sha256_hex(refresh_token)
        now = datetime.now(UTC)
        revoked_ids_for_redis: list[uuid.UUID] = []
        alert_email: str | None = None
        reuse_detected = False
        error_to_raise: UnauthorizedError | None = None
        issued: IssuedAuthResult | None = None
        tenant_id_for_redis: uuid.UUID | None = None

        async with public_db_session(session_factory=self._session_factory) as session:
            found = await self._repo.lookup_refresh_tenant(session, token_hash)
            if found is None:
                raise UnauthorizedError("Invalid refresh token.")

            company_id, session_id = found
            tenant_id_for_redis = company_id
            await set_tenant_context(session, company_id)

            # Row-level lock stops concurrent refresh rotation race conditions
            current = await self._repo.get_refresh_session_for_update(session, session_id)
            if current is None:
                raise UnauthorizedError("Invalid refresh token.")

            user = await self._repo.get_user_by_id(session, current.user_id)
            if current.revoked_at is not None or current.replaced_by_id is not None:
                # BREACH RESPONSE: token already rotated/revoked -> revoke ENTIRE family!
                reuse_detected = True
                revoked_ids_for_redis = await self._repo.revoke_family(
                    session,
                    family_id=current.family_id,
                    revoked_at=now,
                )
                revoked_ids_for_redis.append(current.id)
                if user is not None:
                    alert_email = user.email
                error_to_raise = UnauthorizedError(
                    "Refresh token reuse detected. All sessions in this family were revoked.",
                    slug="token-reuse-detected",
                )
            elif current.expires_at <= now or user is None or not user.is_active:
                current.revoked_at = now
                revoked_ids_for_redis.append(current.id)
                error_to_raise = UnauthorizedError("Refresh token expired or session inactive.")
            else:
                # Happy path: rotate token within the SAME family_id
                issued, new_row = await self._mint_token_pair(
                    session,
                    user=user,
                    family_id=current.family_id,
                    user_agent=user_agent or current.user_agent,
                    ip_address=ip_address or current.ip_address,
                )
                current.revoked_at = now
                current.replaced_by_id = new_row.id
                current.last_used_at = now
                revoked_ids_for_redis.append(current.id)

        # Post-commit side effects (Redis revocation cache + security alert email)
        if tenant_id_for_redis is not None and revoked_ids_for_redis:
            await mark_sessions_revoked(
                self._redis,
                tenant_id_for_redis,
                revoked_ids_for_redis,
                ttl_seconds=self._settings.ACCESS_TOKEN_TTL_SECONDS,
            )

        if reuse_detected:
            logger.warning(
                "refresh_token_reuse_detected",
                tenant_id=str(tenant_id_for_redis),
                revoked_count=len(revoked_ids_for_redis),
            )
            if alert_email:
                await self._email.send(
                    OutboundEmail(
                        to=alert_email,
                        subject="Security Alert: Suspicious session activity on Veltro",
                        text_body=(
                            "We detected reuse of a previously rotated session token and revoked "
                            "that device session family. Please sign in again and consider "
                            "enabling 2FA or changing your password."
                        ),
                    )
                )

        if error_to_raise is not None:
            raise error_to_raise
        assert issued is not None
        return issued

    async def logout(self, refresh_token: str | None) -> None:
        if not refresh_token:
            return
        token_hash = sha256_hex(refresh_token)
        now = datetime.now(UTC)
        tenant_id: uuid.UUID | None = None
        revoked_id: uuid.UUID | None = None

        async with public_db_session(session_factory=self._session_factory) as session:
            found = await self._repo.lookup_refresh_tenant(session, token_hash)
            if found is None:
                return
            company_id, session_id = found
            tenant_id = company_id
            await set_tenant_context(session, company_id)
            row = await self._repo.get_refresh_session_for_update(session, session_id)
            if row is not None and row.revoked_at is None:
                row.revoked_at = now
                revoked_id = row.id

        if tenant_id is not None and revoked_id is not None:
            await mark_sessions_revoked(
                self._redis,
                tenant_id,
                [revoked_id],
                ttl_seconds=self._settings.ACCESS_TOKEN_TTL_SECONDS,
            )

    async def verify_email(self, token_plain: str) -> None:
        now = datetime.now(UTC)
        token_hash = sha256_hex(token_plain)
        async with public_db_session(session_factory=self._session_factory) as session:
            found = await self._repo.lookup_email_token_tenant(session, token_hash)
            if found is None:
                raise BadRequestError("Invalid or expired verification token.")
            company_id, token_id = found
            await set_tenant_context(session, company_id)
            tok = await self._repo.get_email_token_for_update(session, token_id)
            if (
                tok is None
                or tok.purpose != "verify_email"
                or tok.used_at is not None
                or tok.expires_at <= now
            ):
                raise BadRequestError("Invalid or expired verification token.")
            user = await self._repo.get_user_by_id(session, tok.user_id)
            if user is None:
                raise BadRequestError("Invalid or expired verification token.")
            tok.used_at = now
            user.email_verified_at = now

    async def forgot_password(self, email: str) -> None:
        """Always returns cleanly (no email enumeration) and sends reset link if account exists."""
        now = datetime.now(UTC)
        reset_plain = generate_opaque_token(32)
        target_email: str | None = None

        async with public_db_session(session_factory=self._session_factory) as session:
            user = await self._repo.find_user_for_login(session, email)
            if user is not None and user.is_active:
                await set_tenant_context(session, user.company_id)
                await self._repo.create_email_token(
                    session,
                    EmailToken(
                        company_id=user.company_id,
                        user_id=user.id,
                        purpose="reset_password",
                        token_hash=sha256_hex(reset_plain),
                        expires_at=now
                        + timedelta(seconds=self._settings.PASSWORD_RESET_TTL_SECONDS),
                    ),
                )
                target_email = user.email

        if target_email is not None:
            reset_link = (
                f"{self._settings.FRONTEND_URL.rstrip('/')}/reset-password?token={reset_plain}"
            )
            await self._email.send(
                OutboundEmail(
                    to=target_email,
                    subject="Reset your Veltro password",
                    text_body=f"Reset your password using this one-time link:\n\n{reset_link}\n",
                )
            )

    async def reset_password(self, payload: ResetPasswordRequest) -> None:
        now = datetime.now(UTC)
        token_hash = sha256_hex(payload.token)
        new_hash = self._passwords.hash(payload.new_password)
        revoked_ids: list[uuid.UUID] = []
        company_id_for_redis: uuid.UUID | None = None

        async with public_db_session(session_factory=self._session_factory) as session:
            found = await self._repo.lookup_email_token_tenant(session, token_hash)
            if found is None:
                raise BadRequestError("Invalid or expired reset token.")
            company_id, token_id = found
            company_id_for_redis = company_id
            await set_tenant_context(session, company_id)
            tok = await self._repo.get_email_token_for_update(session, token_id)
            if (
                tok is None
                or tok.purpose != "reset_password"
                or tok.used_at is not None
                or tok.expires_at <= now
            ):
                raise BadRequestError("Invalid or expired reset token.")
            user = await self._repo.get_user_by_id(session, tok.user_id)
            if user is None:
                raise BadRequestError("Invalid or expired reset token.")

            tok.used_at = now
            user.password_hash = new_hash
            user.failed_login_attempts = 0
            user.locked_until = None
            revoked_ids = await self._repo.revoke_all_user_sessions(
                session,
                user_id=user.id,
                revoked_at=now,
            )

        if company_id_for_redis is not None and revoked_ids:
            await mark_sessions_revoked(
                self._redis,
                company_id_for_redis,
                revoked_ids,
                ttl_seconds=self._settings.ACCESS_TOKEN_TTL_SECONDS,
            )

    async def setup_2fa(self, auth: AuthContext) -> TwoFactorSetupResponse:
        secret = generate_totp_secret()
        async with tenant_db_session(
            auth.company_id,
            session_factory=self._session_factory,
        ) as session:
            user = await self._repo.get_user_by_id(session, auth.user_id)
            if user is None:
                raise NotFoundError("User not found.")
            if user.totp_enabled:
                raise ConflictError("Two-factor authentication is already enabled.")
            user.totp_secret_enc = self._cipher.encrypt(
                secret,
                associated_data=f"totp:{user.id}".encode("ascii"),
            )
            otpauth_uri = build_totp_uri(
                secret=secret, email=user.email, issuer=self._settings.APP_NAME
            )

        return TwoFactorSetupResponse(
            secret=secret,
            otpauth_uri=otpauth_uri,
            qr_code_svg=build_totp_qr_svg_data_uri(otpauth_uri),
        )

    async def enable_2fa(
        self,
        auth: AuthContext,
        payload: TwoFactorEnableRequest,
    ) -> TwoFactorEnableResponse:
        backup_codes = generate_backup_codes()
        code_hashes = [sha256_hex(normalize_backup_code(c)) for c in backup_codes]
        alert_email: str | None = None

        async with tenant_db_session(
            auth.company_id,
            session_factory=self._session_factory,
        ) as session:
            user = await self._repo.get_user_by_id(session, auth.user_id)
            if user is None:
                raise NotFoundError("User not found.")
            if user.totp_enabled:
                raise ConflictError("Two-factor authentication is already enabled.")
            if not user.totp_secret_enc:
                raise BadRequestError("Run /auth/2fa/setup before enabling 2FA.")

            secret = self._cipher.decrypt(
                user.totp_secret_enc,
                associated_data=f"totp:{user.id}".encode("ascii"),
            )
            ok, matched_step = verify_totp_code(secret, payload.code)
            if not ok or matched_step is None:
                raise UnauthorizedError(
                    "Invalid 6-digit verification code.", slug="invalid-2fa-code"
                )

            user.totp_enabled = True
            user.totp_last_step = matched_step
            await self._repo.replace_recovery_codes(
                session,
                company_id=auth.company_id,
                user_id=auth.user_id,
                code_hashes=code_hashes,
            )
            alert_email = user.email

        if alert_email:
            await self._email.send(
                OutboundEmail(
                    to=alert_email,
                    subject="Two-factor authentication enabled on Veltro",
                    text_body=(
                        "TOTP 2FA is now enabled on your account. Store your backup codes safely."
                    ),
                )
            )
        return TwoFactorEnableResponse(backup_codes=backup_codes)

    async def disable_2fa(self, auth: AuthContext, payload: TwoFactorDisableRequest) -> None:
        now = datetime.now(UTC)
        async with tenant_db_session(
            auth.company_id,
            session_factory=self._session_factory,
        ) as session:
            user = await self._repo.get_user_by_id(session, auth.user_id)
            if user is None:
                raise NotFoundError("User not found.")
            if not user.totp_enabled:
                raise BadRequestError("Two-factor authentication is not enabled.")
            if not self._passwords.verify(user.password_hash, payload.password):
                raise UnauthorizedError("Invalid password.")
            if not await self._verify_totp_or_backup(
                session, user=user, code=payload.code, now=now
            ):
                raise UnauthorizedError(
                    "Invalid verification or recovery code.",
                    slug="invalid-2fa-code",
                )
            user.totp_enabled = False
            user.totp_secret_enc = None
            user.totp_last_step = None
            await self._repo.delete_recovery_codes(session, user_id=auth.user_id)

    async def get_me(self, auth: AuthContext) -> UserSummary:
        async with tenant_db_session(
            auth.company_id,
            session_factory=self._session_factory,
        ) as session:
            user = await self._repo.get_user_by_id(session, auth.user_id)
            if user is None:
                raise NotFoundError("User not found.")
            return _user_summary(user)

    async def list_sessions(self, auth: AuthContext) -> list[SessionItem]:
        now = datetime.now(UTC)
        async with tenant_db_session(
            auth.company_id,
            session_factory=self._session_factory,
        ) as session:
            rows = await self._repo.list_active_sessions(session, user_id=auth.user_id, now=now)
            return [
                SessionItem(
                    id=row.id,
                    user_agent=row.user_agent,
                    ip_address=row.ip_address,
                    created_at=row.created_at,
                    last_used_at=row.last_used_at,
                    expires_at=row.expires_at,
                    is_current=(row.id == auth.session_id),
                )
                for row in rows
            ]

    async def revoke_session(self, auth: AuthContext, session_id: uuid.UUID) -> None:
        now = datetime.now(UTC)
        async with tenant_db_session(
            auth.company_id,
            session_factory=self._session_factory,
        ) as session:
            revoked = await self._repo.revoke_session_by_id(
                session,
                user_id=auth.user_id,
                session_id=session_id,
                revoked_at=now,
            )
        if not revoked:
            raise NotFoundError("Session not found.")
        await mark_sessions_revoked(
            self._redis,
            auth.company_id,
            [session_id],
            ttl_seconds=self._settings.ACCESS_TOKEN_TTL_SECONDS,
        )

    async def revoke_all_sessions(self, auth: AuthContext) -> int:
        now = datetime.now(UTC)
        async with tenant_db_session(
            auth.company_id,
            session_factory=self._session_factory,
        ) as session:
            revoked_ids = await self._repo.revoke_all_user_sessions(
                session,
                user_id=auth.user_id,
                revoked_at=now,
            )
        await mark_sessions_revoked(
            self._redis,
            auth.company_id,
            revoked_ids,
            ttl_seconds=self._settings.ACCESS_TOKEN_TTL_SECONDS,
        )
        return len(revoked_ids)
