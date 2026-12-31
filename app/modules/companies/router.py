"""Company settings and ownership transfer endpoints (/api/v1/company)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from app.core.exceptions import BadRequestError, NotFoundError
from app.db.session import tenant_db_session
from app.modules.audit.service import record_audit_event
from app.modules.auth.dependencies import AuthContext, client_ip
from app.modules.auth.models import Company, Role, User
from app.modules.rbac.service import require_permissions

router = APIRouter(prefix="/company", tags=["Company"])


class CompanySettingsPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    require_2fa: bool | None = None
    timezone: str | None = Field(default=None, max_length=64)


class CompanyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=120)
    logo_url: str | None = Field(default=None, max_length=512)
    logo_public_id: str | None = Field(default=None, max_length=255)
    settings: CompanySettingsPatch | None = None


class TransferOwnershipRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    new_owner_user_id: uuid.UUID


class CompanyResponse(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    status: str
    logo_url: str | None
    settings: dict[str, Any]
    created_at: datetime
    updated_at: datetime


def _to_response(company: Company) -> CompanyResponse:
    return CompanyResponse(
        id=company.id,
        name=company.name,
        slug=company.slug,
        status=company.status,
        logo_url=company.logo_url,
        settings=company.settings,
        created_at=company.created_at,
        updated_at=company.updated_at,
    )


@router.get("", response_model=CompanyResponse, summary="Get current company info & settings")
async def get_company(
    auth: Annotated[AuthContext, Depends(require_permissions("company:read"))],
) -> CompanyResponse:
    async with tenant_db_session(auth.company_id) as session:
        company = (
            await session.execute(select(Company).where(Company.id == auth.company_id))
        ).scalar_one_or_none()
        if company is None:
            raise NotFoundError("Company not found.")
        return _to_response(company)


@router.patch("", response_model=CompanyResponse, summary="Update company settings (Admin+)")
async def update_company(
    payload: CompanyUpdateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("company:write"))],
) -> CompanyResponse:
    changed: list[str] = []
    async with tenant_db_session(auth.company_id) as session:
        company = (
            await session.execute(
                select(Company).where(Company.id == auth.company_id).with_for_update()
            )
        ).scalar_one_or_none()
        if company is None:
            raise NotFoundError("Company not found.")

        if payload.name is not None:
            company.name = payload.name.strip()
            changed.append("name")
        if payload.logo_url is not None:
            company.logo_url = payload.logo_url
            changed.append("logo_url")
        if payload.logo_public_id is not None:
            company.logo_public_id = payload.logo_public_id
            changed.append("logo_public_id")
        if payload.settings is not None:
            updated_settings = dict(company.settings)
            patch = payload.settings.model_dump(exclude_none=True)
            updated_settings.update(patch)
            company.settings = updated_settings
            changed.extend(f"settings.{k}" for k in patch)

        if changed:
            await record_audit_event(
                session,
                company_id=auth.company_id,
                actor_user_id=auth.user_id,
                action="company.updated",
                resource_type="company",
                resource_id=company.id,
                metadata={"fields": changed},
                ip_address=client_ip(request),
                request_id=getattr(request.state, "request_id", None),
            )
        await session.flush()
        return _to_response(company)


@router.post(
    "/transfer-ownership",
    response_model=dict[str, str],
    summary="Transfer company ownership to another active member (Owner only)",
)
async def transfer_ownership(
    payload: TransferOwnershipRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("company:transfer_ownership"))],
) -> dict[str, str]:
    if payload.new_owner_user_id == auth.user_id:
        raise BadRequestError("You are already the owner of this company.")

    async with tenant_db_session(auth.company_id) as session:
        owner_role = (await session.execute(select(Role).where(Role.name == "owner"))).scalar_one()
        admin_role = (await session.execute(select(Role).where(Role.name == "admin"))).scalar_one()

        current_owner = (
            await session.execute(
                select(User)
                .where(User.id == auth.user_id, User.deleted_at.is_(None))
                .with_for_update()
            )
        ).scalar_one_or_none()
        target = (
            await session.execute(
                select(User)
                .where(
                    User.id == payload.new_owner_user_id,
                    User.deleted_at.is_(None),
                    User.is_active.is_(True),
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        if current_owner is None or target is None:
            raise NotFoundError("Target user not found or inactive.")

        current_owner.role_id = admin_role.id
        target.role_id = owner_role.id

        await record_audit_event(
            session,
            company_id=auth.company_id,
            actor_user_id=auth.user_id,
            action="company.ownership_transferred",
            resource_type="company",
            resource_id=auth.company_id,
            metadata={
                "previous_owner_id": str(auth.user_id),
                "new_owner_id": str(target.id),
            },
            ip_address=client_ip(request),
            request_id=getattr(request.state, "request_id", None),
        )

    return {"message": "Ownership transferred successfully."}
