"""Signed employee invitation routes (/api/v1/invitations)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator
from redis.asyncio import Redis
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.core.config import Settings, get_settings
from app.core.email import EmailSender, OutboundEmail
from app.core.exceptions import BadRequestError, ConflictError, NotFoundError
from app.core.security import (
    PasswordService,
    TokenSigner,
    generate_csrf_token,
    generate_opaque_token,
    sha256_hex,
)
from app.db.session import public_db_session, set_tenant_context, tenant_db_session
from app.modules.audit.service import record_audit_event
from app.modules.auth.dependencies import (
    AuthContext,
    client_ip,
    get_email_sender,
    get_optional_redis,
    get_password_service,
    get_token_signer,
)
from app.modules.auth.models import RefreshSession, Role, User
from app.modules.auth.router import _set_auth_cookies
from app.modules.auth.schemas import (
    AuthTokenResponse,
    UserSummary,
    normalize_email,
    validate_strong_password,
)
from app.modules.auth.service import IssuedAuthResult
from app.modules.employees.models import Department, EmployeeProfile
from app.modules.invitations.models import Invitation
from app.modules.rbac.service import assert_can_manage_target_role, require_permissions

router = APIRouter(prefix="/invitations", tags=["Invitations"])

INVITE_TTL_DAYS = 7
_SET_LOOKUP_INVITE_SQL = text("SELECT set_config('app.lookup_invite_token_hash', :val, true)")


class CreateInvitationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    role: str = Field(default="employee", max_length=32)
    department_id: uuid.UUID | None = None

    @field_validator("email")
    @classmethod
    def _norm_email(cls, v: EmailStr) -> str:
        return normalize_email(str(v))

    @field_validator("role")
    @classmethod
    def _norm_role(cls, v: str) -> str:
        return v.strip().lower()


class AcceptInvitationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=16, max_length=256)
    password: str = Field(min_length=10, max_length=128)
    full_name: str | None = Field(default=None, min_length=2, max_length=120)

    @field_validator("password")
    @classmethod
    def _check_pw(cls, v: str) -> str:
        return validate_strong_password(v)


class InvitationItem(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str
    role: str
    department_id: uuid.UUID | None
    expires_at: datetime
    accepted_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime


def _to_item(inv: Invitation) -> InvitationItem:
    return InvitationItem(
        id=inv.id,
        email=inv.email,
        full_name=inv.full_name,
        role=inv.role.name,
        department_id=inv.department_id,
        expires_at=inv.expires_at,
        accepted_at=inv.accepted_at,
        revoked_at=inv.revoked_at,
        created_at=inv.created_at,
    )


@router.post(
    "",
    response_model=InvitationItem,
    status_code=status.HTTP_201_CREATED,
    summary="Send signed tenant-locked employee invitation (HR+)",
)
async def create_invitation(
    payload: CreateInvitationRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("invitation:manage"))],
    settings: Annotated[Settings, Depends(get_settings)],
    email_sender: Annotated[EmailSender, Depends(get_email_sender)],
) -> InvitationItem:
    assert_can_manage_target_role(
        actor_role=auth.role,
        target_role=payload.role,
        allow_equal_for_owner=False,
    )

    plain_token = generate_opaque_token(32)
    now = datetime.now(UTC)

    try:
        async with tenant_db_session(auth.company_id) as session:
            role = (
                await session.execute(select(Role).where(Role.name == payload.role))
            ).scalar_one_or_none()
            if role is None:
                raise BadRequestError(f"Unknown role '{payload.role}'.")

            if payload.department_id is not None:
                dept = (
                    await session.execute(
                        select(Department.id).where(
                            Department.id == payload.department_id,
                            Department.deleted_at.is_(None),
                        )
                    )
                ).scalar_one_or_none()
                if dept is None:
                    raise NotFoundError("Department not found.")

            inv = Invitation(
                id=uuid.uuid4(),
                company_id=auth.company_id,
                email=payload.email,
                full_name=payload.full_name.strip(),
                role_id=role.id,
                role=role,
                department_id=payload.department_id,
                invited_by_id=auth.user_id,
                token_hash=sha256_hex(plain_token),
                expires_at=now + timedelta(days=INVITE_TTL_DAYS),
            )
            session.add(inv)
            await session.flush()

            await record_audit_event(
                session,
                company_id=auth.company_id,
                actor_user_id=auth.user_id,
                action="invitation.created",
                resource_type="invitation",
                resource_id=inv.id,
                metadata={"email": inv.email, "role": role.name},
                ip_address=client_ip(request),
                request_id=getattr(request.state, "request_id", None),
            )
            item = _to_item(inv)
    except IntegrityError as exc:
        raise ConflictError(
            "A pending invitation already exists for this email.",
            slug="invitation-already-exists",
        ) from exc

    invite_link = f"{settings.FRONTEND_URL.rstrip('/')}/accept-invite?token={plain_token}"
    await email_sender.send(
        OutboundEmail(
            to=payload.email,
            subject="You're invited to join Veltro",
            text_body=f"Hi {payload.full_name},\n\nAccept your invitation: {invite_link}\n",
        )
    )
    return item


@router.get("", response_model=list[InvitationItem], summary="List company invitations (HR+)")
async def list_invitations(
    auth: Annotated[AuthContext, Depends(require_permissions("invitation:manage"))],
) -> list[InvitationItem]:
    async with tenant_db_session(auth.company_id) as session:
        rows = (
            (await session.execute(select(Invitation).order_by(Invitation.created_at.desc())))
            .scalars()
            .all()
        )
        return [_to_item(row) for row in rows]


@router.post(
    "/{invitation_id}/revoke",
    response_model=InvitationItem,
    summary="Revoke a pending invitation (HR+)",
)
async def revoke_invitation(
    invitation_id: uuid.UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("invitation:manage"))],
) -> InvitationItem:
    now = datetime.now(UTC)
    async with tenant_db_session(auth.company_id) as session:
        inv = (
            await session.execute(
                select(Invitation).where(Invitation.id == invitation_id).with_for_update()
            )
        ).scalar_one_or_none()
        if inv is None:
            raise NotFoundError("Invitation not found.")
        if inv.accepted_at is not None:
            raise ConflictError("Invitation has already been accepted.")
        if inv.revoked_at is None:
            inv.revoked_at = now
            await record_audit_event(
                session,
                company_id=auth.company_id,
                actor_user_id=auth.user_id,
                action="invitation.revoked",
                resource_type="invitation",
                resource_id=inv.id,
                metadata={"email": inv.email},
                ip_address=client_ip(request),
                request_id=getattr(request.state, "request_id", None),
            )
        return _to_item(inv)


@router.post(
    "/accept",
    response_model=AuthTokenResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Accept signed invitation (locks user to inviter's company)",
)
async def accept_invitation(
    payload: AcceptInvitationRequest,
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    passwords: Annotated[PasswordService, Depends(get_password_service)],
    signer: Annotated[TokenSigner, Depends(get_token_signer)],
    _redis: Annotated[Redis | None, Depends(get_optional_redis)],
) -> AuthTokenResponse:
    now = datetime.now(UTC)
    token_hash = sha256_hex(payload.token)
    password_hash = passwords.hash(payload.password)

    try:
        async with public_db_session() as session:
            await session.execute(_SET_LOOKUP_INVITE_SQL, {"val": token_hash})
            row = (
                await session.execute(
                    select(Invitation.company_id, Invitation.id).where(
                        Invitation.token_hash == token_hash
                    )
                )
            ).first()
            if row is None:
                raise BadRequestError("Invalid or expired invitation token.")
            company_id, inv_id = row[0], row[1]

            await set_tenant_context(session, company_id)
            inv = (
                await session.execute(
                    select(Invitation).where(Invitation.id == inv_id).with_for_update()
                )
            ).scalar_one_or_none()
            if (
                inv is None
                or inv.accepted_at is not None
                or inv.revoked_at is not None
                or inv.expires_at <= now
            ):
                raise BadRequestError("Invalid or expired invitation token.")

            user = User(
                id=uuid.uuid4(),
                company_id=company_id,
                email=inv.email,
                full_name=payload.full_name.strip() if payload.full_name else inv.full_name,
                password_hash=password_hash,
                role_id=inv.role_id,
                role=inv.role,
                email_verified_at=now,  # proved mailbox ownership by clicking signed invite
                last_login_at=now,
            )
            session.add(user)
            await session.flush()

            profile = EmployeeProfile(
                user_id=user.id,
                company_id=company_id,
                department_id=inv.department_id,
                employment_status="active",
            )
            session.add(profile)
            inv.accepted_at = now

            refresh_plain = generate_opaque_token(32)
            csrf_token = generate_csrf_token(settings.CSRF_SECRET_KEY.get_secret_value())
            refresh_row = RefreshSession(
                id=uuid.uuid4(),
                company_id=company_id,
                user_id=user.id,
                family_id=uuid.uuid4(),
                token_hash=sha256_hex(refresh_plain),
                user_agent=(request.headers.get("user-agent") or "")[:512] or None,
                ip_address=client_ip(request),
                created_at=now,
                last_used_at=now,
                expires_at=now + timedelta(seconds=settings.REFRESH_TOKEN_TTL_SECONDS),
            )
            session.add(refresh_row)
            await session.flush()

            await record_audit_event(
                session,
                company_id=company_id,
                actor_user_id=user.id,
                action="invitation.accepted",
                resource_type="invitation",
                resource_id=inv.id,
                metadata={"email": inv.email, "role": inv.role.name},
                ip_address=client_ip(request),
                request_id=getattr(request.state, "request_id", None),
            )

            access_token = signer.create_access_token(
                user_id=user.id,
                company_id=company_id,
                role=inv.role.name,
                session_id=refresh_row.id,
                ttl_seconds=settings.ACCESS_TOKEN_TTL_SECONDS,
            )
            issued = IssuedAuthResult(
                response=AuthTokenResponse(
                    access_token=access_token,
                    expires_in=settings.ACCESS_TOKEN_TTL_SECONDS,
                    user=UserSummary(
                        id=user.id,
                        company_id=company_id,
                        email=user.email,
                        full_name=user.full_name,
                        role=inv.role.name,
                        email_verified=True,
                        totp_enabled=False,
                    ),
                ),
                refresh_token=refresh_plain,
                csrf_token=csrf_token,
            )
    except IntegrityError as exc:
        raise ConflictError(
            "An account with this email already exists on Veltro.",
            slug="email-already-exists",
        ) from exc

    _set_auth_cookies(response, issued, settings)
    return issued.response
