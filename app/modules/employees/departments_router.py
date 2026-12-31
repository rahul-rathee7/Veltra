"""Departments CRUD endpoints (/api/v1/departments)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.core.exceptions import ConflictError, NotFoundError
from app.db.session import tenant_db_session
from app.modules.audit.service import record_audit_event
from app.modules.auth.dependencies import AuthContext, client_ip
from app.modules.auth.models import User
from app.modules.employees.models import Department
from app.modules.rbac.service import require_permissions

router = APIRouter(prefix="/departments", tags=["Departments"])


class DepartmentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=100)
    code: str | None = Field(default=None, max_length=24)
    head_user_id: uuid.UUID | None = None


class DepartmentUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=100)
    code: str | None = Field(default=None, max_length=24)
    head_user_id: uuid.UUID | None = None


class DepartmentResponse(BaseModel):
    id: uuid.UUID
    name: str
    code: str | None
    head_user_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


def _to_response(dept: Department) -> DepartmentResponse:
    return DepartmentResponse(
        id=dept.id,
        name=dept.name,
        code=dept.code,
        head_user_id=dept.head_user_id,
        created_at=dept.created_at,
        updated_at=dept.updated_at,
    )


@router.get("", response_model=list[DepartmentResponse], summary="List active company departments")
async def list_departments(
    auth: Annotated[AuthContext, Depends(require_permissions("department:read"))],
) -> list[DepartmentResponse]:
    async with tenant_db_session(auth.company_id) as session:
        rows = (
            (
                await session.execute(
                    select(Department)
                    .where(Department.deleted_at.is_(None))
                    .order_by(Department.name.asc())
                )
            )
            .scalars()
            .all()
        )
        return [_to_response(row) for row in rows]


@router.post(
    "",
    response_model=DepartmentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create department (HR+)",
)
async def create_department(
    payload: DepartmentCreateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("department:write"))],
) -> DepartmentResponse:
    try:
        async with tenant_db_session(auth.company_id) as session:
            if payload.head_user_id is not None:
                head_exists = (
                    await session.execute(
                        select(User.id).where(
                            User.id == payload.head_user_id,
                            User.deleted_at.is_(None),
                        )
                    )
                ).scalar_one_or_none()
                if head_exists is None:
                    raise NotFoundError("Department head user not found.")

            dept = Department(
                id=uuid.uuid4(),
                company_id=auth.company_id,
                name=payload.name.strip(),
                code=payload.code.strip().upper() if payload.code else None,
                head_user_id=payload.head_user_id,
            )
            session.add(dept)
            await session.flush()

            await record_audit_event(
                session,
                company_id=auth.company_id,
                actor_user_id=auth.user_id,
                action="department.created",
                resource_type="department",
                resource_id=dept.id,
                metadata={"name": dept.name},
                ip_address=client_ip(request),
                request_id=getattr(request.state, "request_id", None),
            )
            return _to_response(dept)
    except IntegrityError as exc:
        raise ConflictError(
            "A department with this name already exists.",
            slug="department-exists",
        ) from exc


@router.patch(
    "/{department_id}",
    response_model=DepartmentResponse,
    summary="Update department (HR+)",
)
async def update_department(
    department_id: uuid.UUID,
    payload: DepartmentUpdateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("department:write"))],
) -> DepartmentResponse:
    try:
        async with tenant_db_session(auth.company_id) as session:
            dept = (
                await session.execute(
                    select(Department)
                    .where(Department.id == department_id, Department.deleted_at.is_(None))
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if dept is None:
                raise NotFoundError("Department not found.")

            changed: list[str] = []
            if payload.name is not None:
                dept.name = payload.name.strip()
                changed.append("name")
            if payload.code is not None:
                dept.code = payload.code.strip().upper()
                changed.append("code")
            if payload.head_user_id is not None:
                head_exists = (
                    await session.execute(
                        select(User.id).where(
                            User.id == payload.head_user_id,
                            User.deleted_at.is_(None),
                        )
                    )
                ).scalar_one_or_none()
                if head_exists is None:
                    raise NotFoundError("Department head user not found.")
                dept.head_user_id = payload.head_user_id
                changed.append("head_user_id")

            if changed:
                await record_audit_event(
                    session,
                    company_id=auth.company_id,
                    actor_user_id=auth.user_id,
                    action="department.updated",
                    resource_type="department",
                    resource_id=dept.id,
                    metadata={"fields": changed},
                    ip_address=client_ip(request),
                    request_id=getattr(request.state, "request_id", None),
                )
            await session.flush()
            return _to_response(dept)
    except IntegrityError as exc:
        raise ConflictError(
            "A department with this name already exists.",
            slug="department-exists",
        ) from exc


@router.delete(
    "/{department_id}",
    response_model=dict[str, str],
    summary="Soft-delete department (HR+)",
)
async def delete_department(
    department_id: uuid.UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("department:write"))],
) -> dict[str, str]:
    now = datetime.now(UTC)
    async with tenant_db_session(auth.company_id) as session:
        dept = (
            await session.execute(
                select(Department)
                .where(Department.id == department_id, Department.deleted_at.is_(None))
                .with_for_update()
            )
        ).scalar_one_or_none()
        if dept is None:
            raise NotFoundError("Department not found.")
        dept.deleted_at = now
        await record_audit_event(
            session,
            company_id=auth.company_id,
            actor_user_id=auth.user_id,
            action="department.deleted",
            resource_type="department",
            resource_id=dept.id,
            metadata={"name": dept.name},
            ip_address=client_ip(request),
            request_id=getattr(request.state, "request_id", None),
        )
    return {"message": "Department deleted."}
