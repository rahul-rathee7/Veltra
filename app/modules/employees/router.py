"""Employees endpoints (/api/v1/employees) with field-level DTOs & encrypted HR fields."""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from redis.asyncio import Redis
from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError

from app.core.config import Settings, get_settings
from app.core.exceptions import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.pagination import CursorPage, decode_cursor, encode_cursor
from app.core.security import FieldCipher
from app.db.session import tenant_db_session
from app.modules.audit.service import record_audit_event
from app.modules.auth.dependencies import (
    AuthContext,
    client_ip,
    get_current_auth,
    get_field_cipher,
    get_optional_redis,
    mark_sessions_revoked,
)
from app.modules.auth.models import Role, User
from app.modules.auth.repository import AuthRepository
from app.modules.employees.models import Department, EmployeeProfile
from app.modules.rbac.service import (
    assert_can_manage_target_role,
    get_permissions_for_role,
    require_permissions,
    role_rank,
)

router = APIRouter(prefix="/employees", tags=["Employees"])


# ── Field-Level Response DTOs (Zero Over-Exposure) ────────────────────────────


class EmployeeDirectoryView(BaseModel):
    """Peer view — basic non-sensitive directory fields only."""

    id: uuid.UUID
    full_name: str
    role: str
    department_id: uuid.UUID | None
    job_title: str | None
    avatar_url: str | None
    employment_status: str


class EmployeeSelfView(EmployeeDirectoryView):
    """Self view — adds own contact details & read-only compensation (NO hr_notes)."""

    email: str
    phone: str | None
    employee_code: str | None
    joining_date: date | None
    manager_id: uuid.UUID | None
    is_active: bool
    salary: str | None
    tax_id: str | None
    bank_account: str | None


class EmployeeHRView(EmployeeSelfView):
    """HR+ view — full profile including decrypted internal hr_notes."""

    hr_notes: str | None


class EmployeeUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    full_name: str | None = Field(default=None, min_length=2, max_length=120)
    phone: str | None = Field(default=None, max_length=32)
    avatar_url: str | None = Field(default=None, max_length=512)
    avatar_public_id: str | None = Field(default=None, max_length=255)
    # HR+-only fields (rejected with 403 if non-HR tries to set them)
    job_title: str | None = Field(default=None, max_length=120)
    department_id: uuid.UUID | None = None
    manager_id: uuid.UUID | None = None
    employee_code: str | None = Field(default=None, max_length=32)
    joining_date: date | None = None
    employment_status: str | None = Field(default=None, pattern="^(active|on_leave|terminated)$")


class CompensationUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    salary: str | None = Field(default=None, max_length=64)
    tax_id: str | None = Field(default=None, max_length=64)
    bank_account: str | None = Field(default=None, max_length=128)
    hr_notes: str | None = Field(default=None, max_length=1500)


class RoleChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: str = Field(min_length=2, max_length=32)


def _aad(company_id: uuid.UUID, user_id: uuid.UUID) -> bytes:
    """Bind ciphertext to exact (company_id, user_id) so rows cannot be swapped across users."""
    return f"emp:{company_id}:{user_id}".encode("ascii")


def _dec(cipher: FieldCipher, value: str | None, aad: bytes) -> str | None:
    if value is None:
        return None
    return cipher.decrypt(value, associated_data=aad)


def _build_employee_view(
    *,
    user: User,
    profile: EmployeeProfile | None,
    viewer_id: uuid.UUID,
    can_read_sensitive: bool,
    cipher: FieldCipher,
) -> EmployeeHRView | EmployeeSelfView | EmployeeDirectoryView:
    base_data = {
        "id": user.id,
        "full_name": user.full_name,
        "role": user.role.name,
        "department_id": profile.department_id if profile else None,
        "job_title": profile.job_title if profile else None,
        "avatar_url": profile.avatar_url if profile else None,
        "employment_status": profile.employment_status if profile else "active",
    }
    is_self = user.id == viewer_id
    if not (is_self or can_read_sensitive):
        # CRITICAL: encrypted columns are NEVER even decrypted in memory for unauthorized peers
        return EmployeeDirectoryView(**base_data)

    aad = _aad(user.company_id, user.id)
    self_data = {
        **base_data,
        "email": user.email,
        "phone": profile.phone if profile else None,
        "employee_code": profile.employee_code if profile else None,
        "joining_date": profile.joining_date if profile else None,
        "manager_id": profile.manager_id if profile else None,
        "is_active": user.is_active,
        "salary": _dec(cipher, profile.salary_enc, aad) if profile else None,
        "tax_id": _dec(cipher, profile.tax_id_enc, aad) if profile else None,
        "bank_account": _dec(cipher, profile.bank_account_enc, aad) if profile else None,
    }
    if not can_read_sensitive:
        return EmployeeSelfView(**self_data)

    return EmployeeHRView(
        **self_data,
        hr_notes=_dec(cipher, profile.hr_notes_enc, aad) if profile else None,
    )


@router.get(
    "",
    response_model=CursorPage[EmployeeDirectoryView],
    summary="List company employee directory (cursor-paginated peer view)",
)
async def list_employees(
    auth: Annotated[AuthContext, Depends(require_permissions("employee:read"))],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    cursor: Annotated[str | None, Query()] = None,
    department_id: Annotated[uuid.UUID | None, Query()] = None,
    employment_status: Annotated[
        str | None, Query(pattern="^(active|on_leave|terminated)$")
    ] = None,
) -> CursorPage[EmployeeDirectoryView]:
    async with tenant_db_session(auth.company_id) as session:
        stmt = (
            select(User, EmployeeProfile)
            .outerjoin(EmployeeProfile, EmployeeProfile.user_id == User.id)
            .where(User.deleted_at.is_(None))
        )
        if department_id is not None:
            stmt = stmt.where(EmployeeProfile.department_id == department_id)
        if employment_status is not None:
            stmt = stmt.where(EmployeeProfile.employment_status == employment_status)
        if cursor:
            cursor_ts, cursor_id = decode_cursor(cursor)
            stmt = stmt.where(
                or_(
                    User.created_at < cursor_ts,
                    and_(User.created_at == cursor_ts, User.id < cursor_id),
                )
            )
        stmt = stmt.order_by(User.created_at.desc(), User.id.desc()).limit(limit + 1)
        rows = (await session.execute(stmt)).all()
        has_more = len(rows) > limit
        page_rows = rows[:limit]
        next_cursor = (
            encode_cursor(page_rows[-1][0].created_at, page_rows[-1][0].id)
            if has_more and page_rows
            else None
        )
        items = [
            EmployeeDirectoryView(
                id=user.id,
                full_name=user.full_name,
                role=user.role.name,
                department_id=profile.department_id if profile else None,
                job_title=profile.job_title if profile else None,
                avatar_url=profile.avatar_url if profile else None,
                employment_status=profile.employment_status if profile else "active",
            )
            for user, profile in page_rows
        ]
        return CursorPage(items=items, next_cursor=next_cursor, has_more=has_more, limit=limit)


@router.get(
    "/{employee_id}",
    response_model=EmployeeHRView | EmployeeSelfView | EmployeeDirectoryView,
    summary="Get employee profile with role-filtered field-level security",
)
async def get_employee(
    employee_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_permissions("employee:read"))],
    cipher: Annotated[FieldCipher, Depends(get_field_cipher)],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
) -> EmployeeHRView | EmployeeSelfView | EmployeeDirectoryView:
    perms = await get_permissions_for_role(auth.role, redis_client=redis_client)
    can_read_sensitive = "employee:read_sensitive" in perms

    async with tenant_db_session(auth.company_id) as session:
        row = (
            await session.execute(
                select(User, EmployeeProfile)
                .outerjoin(EmployeeProfile, EmployeeProfile.user_id == User.id)
                .where(User.id == employee_id, User.deleted_at.is_(None))
            )
        ).first()
        if row is None:
            # Uniform 404 for nonexistent AND cross-tenant UUIDs (prevents existence leaks)
            raise NotFoundError("Employee not found.")
        user, profile = row[0], row[1]
        return _build_employee_view(
            user=user,
            profile=profile,
            viewer_id=auth.user_id,
            can_read_sensitive=can_read_sensitive,
            cipher=cipher,
        )


@router.patch(
    "/{employee_id}",
    response_model=EmployeeHRView | EmployeeSelfView | EmployeeDirectoryView,
    summary="Update self basic profile or HR+-managed profile fields",
)
async def update_employee(
    employee_id: uuid.UUID,
    payload: EmployeeUpdateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    cipher: Annotated[FieldCipher, Depends(get_field_cipher)],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
) -> EmployeeHRView | EmployeeSelfView | EmployeeDirectoryView:
    perms = await get_permissions_for_role(auth.role, redis_client=redis_client)
    can_write_hr = "employee:write" in perms
    can_read_sensitive = "employee:read_sensitive" in perms
    is_self = employee_id == auth.user_id

    if not is_self and not can_write_hr:
        raise ForbiddenError("Not permitted to edit another employee's profile.")

    hr_only_fields = {
        "job_title",
        "department_id",
        "manager_id",
        "employee_code",
        "joining_date",
        "employment_status",
    }
    sent_fields = payload.model_dump(exclude_unset=True)
    if not can_write_hr and (hr_only_fields & sent_fields.keys()):
        raise ForbiddenError(
            "Only HR+ may edit job title, department, manager, code, joining date, or status.",
            slug="hr-field-forbidden",
        )

    try:
        async with tenant_db_session(auth.company_id) as session:
            row = (
                await session.execute(
                    select(User, EmployeeProfile)
                    .outerjoin(EmployeeProfile, EmployeeProfile.user_id == User.id)
                    .where(User.id == employee_id, User.deleted_at.is_(None))
                    .with_for_update(of=User)
                )
            ).first()
            if row is None:
                raise NotFoundError("Employee not found.")
            user, profile = row[0], row[1]

            if profile is None:
                profile = EmployeeProfile(
                    user_id=user.id,
                    company_id=auth.company_id,
                    employment_status="active",
                )
                session.add(profile)
                await session.flush()

            if payload.full_name is not None:
                user.full_name = payload.full_name.strip()
            if payload.phone is not None:
                profile.phone = payload.phone.strip()
            if payload.avatar_url is not None:
                profile.avatar_url = payload.avatar_url
            if payload.avatar_public_id is not None:
                profile.avatar_public_id = payload.avatar_public_id

            if can_write_hr:
                if "department_id" in sent_fields and payload.department_id is not None:
                    dept_ok = (
                        await session.execute(
                            select(Department.id).where(
                                Department.id == payload.department_id,
                                Department.deleted_at.is_(None),
                            )
                        )
                    ).scalar_one_or_none()
                    if dept_ok is None:
                        raise NotFoundError("Department not found.")
                if "manager_id" in sent_fields and payload.manager_id is not None:
                    if payload.manager_id == employee_id:
                        raise BadRequestError("An employee cannot be their own manager.")
                    mgr_ok = (
                        await session.execute(
                            select(User.id).where(
                                User.id == payload.manager_id,
                                User.deleted_at.is_(None),
                            )
                        )
                    ).scalar_one_or_none()
                    if mgr_ok is None:
                        raise NotFoundError("Manager not found.")

                for field_name in hr_only_fields:
                    if field_name in sent_fields:
                        setattr(profile, field_name, sent_fields[field_name])

            await session.flush()
            if sent_fields:
                await record_audit_event(
                    session,
                    company_id=auth.company_id,
                    actor_user_id=auth.user_id,
                    action="employee.updated",
                    resource_type="employee",
                    resource_id=user.id,
                    metadata={"fields": sorted(sent_fields.keys())},
                    ip_address=client_ip(request),
                    request_id=getattr(request.state, "request_id", None),
                )

            return _build_employee_view(
                user=user,
                profile=profile,
                viewer_id=auth.user_id,
                can_read_sensitive=can_read_sensitive,
                cipher=cipher,
            )
    except IntegrityError as exc:
        raise ConflictError(
            "Employee code is already in use inside this company.",
            slug="employee-code-exists",
        ) from exc


@router.patch(
    "/{employee_id}/compensation",
    response_model=EmployeeHRView,
    summary="Update AES-256-GCM encrypted salary, tax ID, bank & HR notes (HR+)",
)
async def update_compensation(
    employee_id: uuid.UUID,
    payload: CompensationUpdateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("employee:write_sensitive"))],
    cipher: Annotated[FieldCipher, Depends(get_field_cipher)],
) -> EmployeeHRView:
    sent = payload.model_dump(exclude_unset=True)
    async with tenant_db_session(auth.company_id) as session:
        row = (
            await session.execute(
                select(User, EmployeeProfile)
                .outerjoin(EmployeeProfile, EmployeeProfile.user_id == User.id)
                .where(User.id == employee_id, User.deleted_at.is_(None))
            )
        ).first()
        if row is None:
            raise NotFoundError("Employee not found.")
        user, profile = row[0], row[1]

        if profile is None:
            profile = EmployeeProfile(
                user_id=user.id,
                company_id=auth.company_id,
                employment_status="active",
            )
            session.add(profile)
            await session.flush()

        aad = _aad(auth.company_id, user.id)
        for plain_field, enc_col in (
            ("salary", "salary_enc"),
            ("tax_id", "tax_id_enc"),
            ("bank_account", "bank_account_enc"),
            ("hr_notes", "hr_notes_enc"),
        ):
            if plain_field in sent:
                raw_val = sent[plain_field]
                encrypted = (
                    cipher.encrypt(str(raw_val), associated_data=aad)
                    if raw_val is not None
                    else None
                )
                setattr(profile, enc_col, encrypted)

        await session.flush()
        # Audit ONLY field names — NEVER log plaintext salary, tax ID, bank, or HR notes!
        if sent:
            await record_audit_event(
                session,
                company_id=auth.company_id,
                actor_user_id=auth.user_id,
                action="employee.compensation_updated",
                resource_type="employee",
                resource_id=user.id,
                metadata={"fields": sorted(sent.keys())},
                ip_address=client_ip(request),
                request_id=getattr(request.state, "request_id", None),
            )

        view = _build_employee_view(
            user=user,
            profile=profile,
            viewer_id=auth.user_id,
            can_read_sensitive=True,
            cipher=cipher,
        )
        assert isinstance(view, EmployeeHRView)
        return view


@router.patch(
    "/{employee_id}/role",
    response_model=dict[str, str],
    summary="Change employee RBAC role with anti-escalation checks (HR+)",
)
async def change_employee_role(
    employee_id: uuid.UUID,
    payload: RoleChangeRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("role:assign"))],
) -> dict[str, str]:
    new_role_name = payload.role.strip().lower()
    if new_role_name == "owner":
        raise ForbiddenError(
            "Use POST /company/transfer-ownership to assign the owner role.",
            slug="use-ownership-transfer",
        )
    assert_can_manage_target_role(actor_role=auth.role, target_role=new_role_name)

    async with tenant_db_session(auth.company_id) as session:
        user = (
            await session.execute(
                select(User)
                .where(User.id == employee_id, User.deleted_at.is_(None))
                .with_for_update()
            )
        ).scalar_one_or_none()
        if user is None:
            raise NotFoundError("Employee not found.")

        old_role_name = user.role.name
        if old_role_name == "owner":
            raise ForbiddenError("Owner role cannot be demoted via this endpoint.")
        assert_can_manage_target_role(actor_role=auth.role, target_role=old_role_name)

        new_role = (
            await session.execute(select(Role).where(Role.name == new_role_name))
        ).scalar_one_or_none()
        if new_role is None:
            raise BadRequestError(f"Unknown role '{new_role_name}'.")

        user.role_id = new_role.id
        await record_audit_event(
            session,
            company_id=auth.company_id,
            actor_user_id=auth.user_id,
            action="employee.role_changed",
            resource_type="employee",
            resource_id=user.id,
            metadata={"from_role": old_role_name, "to_role": new_role_name},
            ip_address=client_ip(request),
            request_id=getattr(request.state, "request_id", None),
        )

    return {"message": f"Role updated from {old_role_name} to {new_role_name}."}


@router.post(
    "/{employee_id}/deactivate",
    response_model=dict[str, str],
    summary="Deactivate employee & immediately revoke all active sessions (HR+)",
)
async def deactivate_employee(
    employee_id: uuid.UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("employee:deactivate"))],
    settings: Annotated[Settings, Depends(get_settings)],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
) -> dict[str, str]:
    now = datetime.now(UTC)
    repo = AuthRepository()
    revoked_ids: list[uuid.UUID] = []

    async with tenant_db_session(auth.company_id) as session:
        user = (
            await session.execute(
                select(User)
                .where(User.id == employee_id, User.deleted_at.is_(None))
                .with_for_update()
            )
        ).scalar_one_or_none()
        if user is None:
            raise NotFoundError("Employee not found.")
        if user.role.name == "owner":
            if auth.role != "owner":
                raise ForbiddenError("Only an owner may deactivate an owner account.")
            owner_count = (
                await session.execute(
                    select(func.count(User.id))
                    .join(Role, Role.id == User.role_id)
                    .where(
                        Role.name == "owner",
                        User.is_active.is_(True),
                        User.deleted_at.is_(None),
                    )
                )
            ).scalar_one()
            if owner_count <= 1:
                raise ConflictError("Cannot deactivate the last active company owner.")
        elif role_rank(auth.role) <= role_rank(user.role.name) and auth.role not in (
            "owner",
            "admin",
        ):
            raise ForbiddenError("Not permitted to deactivate this user.")

        assert_can_manage_target_role(actor_role=auth.role, target_role=user.role.name)

        user.is_active = False
        profile = (
            await session.execute(select(EmployeeProfile).where(EmployeeProfile.user_id == user.id))
        ).scalar_one_or_none()
        if profile is not None:
            profile.employment_status = "terminated"

        revoked_ids = await repo.revoke_all_user_sessions(
            session,
            user_id=user.id,
            revoked_at=now,
        )
        await record_audit_event(
            session,
            company_id=auth.company_id,
            actor_user_id=auth.user_id,
            action="employee.deactivated",
            resource_type="employee",
            resource_id=user.id,
            metadata={"revoked_sessions": len(revoked_ids)},
            ip_address=client_ip(request),
            request_id=getattr(request.state, "request_id", None),
        )

    # Immediately block even non-expired access JWTs via Redis revocation cache
    await mark_sessions_revoked(
        redis_client,
        auth.company_id,
        revoked_ids,
        ttl_seconds=settings.ACCESS_TOKEN_TTL_SECONDS,
    )
    return {"message": "Employee deactivated and all sessions revoked."}
