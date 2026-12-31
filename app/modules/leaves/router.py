"""Leave workflow endpoints (/api/v1/leave) w/ FOR UPDATE locks & Idempotency-Key."""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from redis.asyncio import Redis
from sqlalchemy import and_, or_, select
from sqlalchemy.exc import IntegrityError

from app.core.exceptions import BadRequestError, ConflictError, ForbiddenError, NotFoundError
from app.core.pagination import CursorPage, decode_cursor, encode_cursor
from app.db.session import tenant_db_session
from app.modules.audit.service import record_audit_event
from app.modules.auth.dependencies import (
    AuthContext,
    client_ip,
    get_current_auth,
    get_optional_redis,
)
from app.modules.auth.models import User
from app.modules.employees.models import EmployeeProfile
from app.modules.leaves.models import LeaveBalance, LeaveRequest, LeaveType
from app.modules.rbac.service import get_permissions_for_role, require_permissions

router = APIRouter(prefix="/leave", tags=["Leave Workflow"])


class LeaveTypeCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=80)
    default_days: int = Field(ge=0, le=365)
    is_paid: bool = True


class LeaveTypeUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=80)
    default_days: int | None = Field(default=None, ge=0, le=365)
    is_paid: bool | None = None
    is_active: bool | None = None


class LeaveTypeResponse(BaseModel):
    id: uuid.UUID
    name: str
    default_days: int
    is_paid: bool
    is_active: bool


class LeaveBalanceAllocateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: uuid.UUID
    leave_type_id: uuid.UUID
    year: int = Field(ge=2020, le=2100)
    allocated_days: int = Field(ge=0, le=365)


class LeaveBalanceResponse(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    leave_type_id: uuid.UUID
    year: int
    allocated_days: int
    used_days: int
    pending_days: int
    available_days: int


class LeaveRequestCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    leave_type_id: uuid.UUID
    start_date: date
    end_date: date
    reason: str | None = Field(default=None, max_length=500)


class LeaveReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: str = Field(pattern="^(approved|rejected)$")
    review_note: str | None = Field(default=None, max_length=500)


class LeaveRequestResponse(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    leave_type_id: uuid.UUID
    start_date: date
    end_date: date
    days_count: int
    reason: str | None
    status: str
    reviewed_by_id: uuid.UUID | None
    reviewed_at: datetime | None
    review_note: str | None
    created_at: datetime


def _balance_resp(row: LeaveBalance) -> LeaveBalanceResponse:
    return LeaveBalanceResponse(
        id=row.id,
        user_id=row.user_id,
        leave_type_id=row.leave_type_id,
        year=row.year,
        allocated_days=row.allocated_days,
        used_days=row.used_days,
        pending_days=row.pending_days,
        available_days=row.allocated_days - row.used_days - row.pending_days,
    )


def _req_resp(row: LeaveRequest) -> LeaveRequestResponse:
    return LeaveRequestResponse(
        id=row.id,
        user_id=row.user_id,
        leave_type_id=row.leave_type_id,
        start_date=row.start_date,
        end_date=row.end_date,
        days_count=row.days_count,
        reason=row.reason,
        status=row.status,
        reviewed_by_id=row.reviewed_by_id,
        reviewed_at=row.reviewed_at,
        review_note=row.review_note,
        created_at=row.created_at,
    )


def calculate_leave_days(start_date: date, end_date: date) -> int:
    """Inclusive calendar day count (validates end_date >= start_date & same year)."""
    if end_date < start_date:
        raise BadRequestError("end_date must be on or after start_date.")
    if start_date.year != end_date.year:
        raise BadRequestError("Leave requests cannot span across calendar years.")
    return (end_date - start_date).days + 1


# ── Leave Types ───────────────────────────────────────────────────────────────


@router.get("/types", response_model=list[LeaveTypeResponse], summary="List leave types")
async def list_leave_types(
    auth: Annotated[AuthContext, Depends(get_current_auth)],
) -> list[LeaveTypeResponse]:
    async with tenant_db_session(auth.company_id) as session:
        rows = (
            (await session.execute(select(LeaveType).order_by(LeaveType.name.asc())))
            .scalars()
            .all()
        )
        return [
            LeaveTypeResponse(
                id=r.id,
                name=r.name,
                default_days=r.default_days,
                is_paid=r.is_paid,
                is_active=r.is_active,
            )
            for r in rows
        ]


@router.post(
    "/types",
    response_model=LeaveTypeResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create leave type (HR+)",
)
async def create_leave_type(
    payload: LeaveTypeCreateRequest,
    auth: Annotated[AuthContext, Depends(require_permissions("employee:write"))],
) -> LeaveTypeResponse:
    try:
        async with tenant_db_session(auth.company_id) as session:
            lt = LeaveType(
                id=uuid.uuid4(),
                company_id=auth.company_id,
                name=payload.name.strip(),
                default_days=payload.default_days,
                is_paid=payload.is_paid,
                is_active=True,
            )
            session.add(lt)
            await session.flush()
            return LeaveTypeResponse(
                id=lt.id,
                name=lt.name,
                default_days=lt.default_days,
                is_paid=lt.is_paid,
                is_active=lt.is_active,
            )
    except IntegrityError as exc:
        raise ConflictError("A leave type with this name already exists.") from exc


@router.patch(
    "/types/{leave_type_id}",
    response_model=LeaveTypeResponse,
    summary="Update leave type (HR+)",
)
async def update_leave_type(
    leave_type_id: uuid.UUID,
    payload: LeaveTypeUpdateRequest,
    auth: Annotated[AuthContext, Depends(require_permissions("employee:write"))],
) -> LeaveTypeResponse:
    try:
        async with tenant_db_session(auth.company_id) as session:
            lt = (
                await session.execute(
                    select(LeaveType).where(LeaveType.id == leave_type_id).with_for_update()
                )
            ).scalar_one_or_none()
            if lt is None:
                raise NotFoundError("Leave type not found.")
            if payload.name is not None:
                lt.name = payload.name.strip()
            if payload.default_days is not None:
                lt.default_days = payload.default_days
            if payload.is_paid is not None:
                lt.is_paid = payload.is_paid
            if payload.is_active is not None:
                lt.is_active = payload.is_active
            await session.flush()
            return LeaveTypeResponse(
                id=lt.id,
                name=lt.name,
                default_days=lt.default_days,
                is_paid=lt.is_paid,
                is_active=lt.is_active,
            )
    except IntegrityError as exc:
        raise ConflictError("A leave type with this name already exists.") from exc


# ── Balances ──────────────────────────────────────────────────────────────────


@router.post(
    "/balances/allocate",
    response_model=LeaveBalanceResponse,
    summary="Allocate or update annual leave balance for an employee (HR+)",
)
async def allocate_balance(
    payload: LeaveBalanceAllocateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("leave:read_all"))],
) -> LeaveBalanceResponse:
    async with tenant_db_session(auth.company_id) as session:
        user_ok = (
            await session.execute(
                select(User.id).where(User.id == payload.user_id, User.deleted_at.is_(None))
            )
        ).scalar_one_or_none()
        type_ok = (
            await session.execute(select(LeaveType.id).where(LeaveType.id == payload.leave_type_id))
        ).scalar_one_or_none()
        if user_ok is None or type_ok is None:
            raise NotFoundError("User or leave type not found.")

        bal = (
            await session.execute(
                select(LeaveBalance)
                .where(
                    LeaveBalance.user_id == payload.user_id,
                    LeaveBalance.leave_type_id == payload.leave_type_id,
                    LeaveBalance.year == payload.year,
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        if bal is None:
            bal = LeaveBalance(
                id=uuid.uuid4(),
                company_id=auth.company_id,
                user_id=payload.user_id,
                leave_type_id=payload.leave_type_id,
                year=payload.year,
                allocated_days=payload.allocated_days,
                used_days=0,
                pending_days=0,
            )
            session.add(bal)
        else:
            if payload.allocated_days < bal.used_days + bal.pending_days:
                raise ConflictError(
                    "allocated_days cannot be less than used_days + pending_days.",
                    slug="invalid-allocation",
                )
            bal.allocated_days = payload.allocated_days

        await session.flush()
        await record_audit_event(
            session,
            company_id=auth.company_id,
            actor_user_id=auth.user_id,
            action="leave.balance_allocated",
            resource_type="leave_balance",
            resource_id=bal.id,
            metadata={
                "user_id": str(payload.user_id),
                "year": payload.year,
                "allocated_days": payload.allocated_days,
            },
            ip_address=client_ip(request),
            request_id=getattr(request.state, "request_id", None),
        )
        return _balance_resp(bal)


@router.get("/balances/me", response_model=list[LeaveBalanceResponse], summary="View own balances")
async def get_my_balances(
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    year: Annotated[int | None, Query(ge=2020, le=2100)] = None,
) -> list[LeaveBalanceResponse]:
    async with tenant_db_session(auth.company_id) as session:
        stmt = select(LeaveBalance).where(LeaveBalance.user_id == auth.user_id)
        if year is not None:
            stmt = stmt.where(LeaveBalance.year == year)
        rows = (await session.execute(stmt.order_by(LeaveBalance.year.desc()))).scalars().all()
        return [_balance_resp(r) for r in rows]


@router.get(
    "/balances",
    response_model=list[LeaveBalanceResponse],
    summary="View company leave balances (HR+)",
)
async def list_balances(
    auth: Annotated[AuthContext, Depends(require_permissions("leave:read_all"))],
    user_id: Annotated[uuid.UUID | None, Query()] = None,
    year: Annotated[int | None, Query(ge=2020, le=2100)] = None,
) -> list[LeaveBalanceResponse]:
    async with tenant_db_session(auth.company_id) as session:
        stmt = select(LeaveBalance)
        if user_id is not None:
            stmt = stmt.where(LeaveBalance.user_id == user_id)
        if year is not None:
            stmt = stmt.where(LeaveBalance.year == year)
        rows = (await session.execute(stmt.order_by(LeaveBalance.year.desc()))).scalars().all()
        return [_balance_resp(r) for r in rows]


# ── Requests (Idempotency-Key + SELECT ... FOR UPDATE) ────────────────────────


@router.post(
    "/requests",
    response_model=LeaveRequestResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Submit leave request (Idempotency-Key + FOR UPDATE row lock)",
)
async def create_leave_request(
    payload: LeaveRequestCreate,
    request: Request,
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key", max_length=128)] = None,
) -> LeaveRequestResponse:
    days_count = calculate_leave_days(payload.start_date, payload.end_date)
    year = payload.start_date.year
    clean_key = idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None

    async with tenant_db_session(auth.company_id) as session:
        # 1. Idempotency check: duplicate submission returns original request cleanly
        if clean_key is not None:
            existing = (
                await session.execute(
                    select(LeaveRequest).where(
                        LeaveRequest.user_id == auth.user_id,
                        LeaveRequest.idempotency_key == clean_key,
                    )
                )
            ).scalar_one_or_none()
            if existing is not None:
                return _req_resp(existing)

        # 2. Pessimistic row lock — concurrent request blocks here until COMMIT!
        bal = (
            await session.execute(
                select(LeaveBalance)
                .where(
                    LeaveBalance.user_id == auth.user_id,
                    LeaveBalance.leave_type_id == payload.leave_type_id,
                    LeaveBalance.year == year,
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        if bal is None:
            raise NotFoundError("No leave balance allocated for this leave type and year.")

        # 3. Atomic balance availability check
        available = bal.allocated_days - bal.used_days - bal.pending_days
        if available < days_count:
            raise ConflictError(
                f"Requested {days_count} day(s); only {available} available.",
                slug="insufficient-leave",
                title="Insufficient Leave Balance",
            )

        # 4. Reserve pending_days + insert request + append audit log in same ACID tx
        bal.pending_days += days_count
        req = LeaveRequest(
            id=uuid.uuid4(),
            company_id=auth.company_id,
            user_id=auth.user_id,
            leave_type_id=payload.leave_type_id,
            start_date=payload.start_date,
            end_date=payload.end_date,
            days_count=days_count,
            reason=payload.reason,
            status="pending",
            idempotency_key=clean_key,
        )
        session.add(req)
        try:
            await session.flush()
        except IntegrityError as exc:
            # Concurrent duplicate with identical Idempotency-Key raced past SELECT
            raise ConflictError(
                "Duplicate leave request with this Idempotency-Key.",
                slug="duplicate-idempotency-key",
            ) from exc

        await record_audit_event(
            session,
            company_id=auth.company_id,
            actor_user_id=auth.user_id,
            action="leave.requested",
            resource_type="leave_request",
            resource_id=req.id,
            metadata={"days_count": days_count, "year": year},
            ip_address=client_ip(request),
            request_id=getattr(request.state, "request_id", None),
        )
        return _req_resp(req)


@router.get(
    "/requests",
    response_model=CursorPage[LeaveRequestResponse],
    summary="List leave requests (Employee=own, Manager=own+reports, HR+=all)",
)
async def list_leave_requests(
    auth: Annotated[AuthContext, Depends(get_current_auth)],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    cursor: Annotated[str | None, Query()] = None,
    status_filter: Annotated[
        str | None,
        Query(alias="status", pattern="^(pending|approved|rejected|cancelled)$"),
    ] = None,
) -> CursorPage[LeaveRequestResponse]:
    perms = await get_permissions_for_role(auth.role, redis_client=redis_client)
    can_read_all = "leave:read_all" in perms
    is_manager = "leave:approve" in perms and not can_read_all

    async with tenant_db_session(auth.company_id) as session:
        stmt = select(LeaveRequest)
        if not can_read_all:
            if is_manager:
                reports_subq = select(EmployeeProfile.user_id).where(
                    EmployeeProfile.manager_id == auth.user_id
                )
                stmt = stmt.where(
                    or_(
                        LeaveRequest.user_id == auth.user_id,
                        LeaveRequest.user_id.in_(reports_subq),
                    )
                )
            else:
                stmt = stmt.where(LeaveRequest.user_id == auth.user_id)

        if status_filter is not None:
            stmt = stmt.where(LeaveRequest.status == status_filter)
        if cursor:
            c_ts, c_id = decode_cursor(cursor)
            stmt = stmt.where(
                or_(
                    LeaveRequest.created_at < c_ts,
                    and_(LeaveRequest.created_at == c_ts, LeaveRequest.id < c_id),
                )
            )
        stmt = stmt.order_by(LeaveRequest.created_at.desc(), LeaveRequest.id.desc()).limit(
            limit + 1
        )
        rows = list((await session.execute(stmt)).scalars().all())
        has_more = len(rows) > limit
        page_rows = rows[:limit]
        next_cursor = (
            encode_cursor(page_rows[-1].created_at, page_rows[-1].id)
            if has_more and page_rows
            else None
        )
        return CursorPage(
            items=[_req_resp(r) for r in page_rows],
            next_cursor=next_cursor,
            has_more=has_more,
            limit=limit,
        )


@router.post(
    "/requests/{request_id}/review",
    response_model=LeaveRequestResponse,
    summary="Approve or reject a pending leave request (no self-approval)",
)
async def review_leave_request(
    request_id: uuid.UUID,
    payload: LeaveReviewRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("leave:approve"))],
    redis_client: Annotated[Redis | None, Depends(get_optional_redis)],
) -> LeaveRequestResponse:
    perms = await get_permissions_for_role(auth.role, redis_client=redis_client)
    can_read_all = "leave:read_all" in perms
    now = datetime.now(UTC)

    async with tenant_db_session(auth.company_id) as session:
        req = (
            await session.execute(
                select(LeaveRequest).where(LeaveRequest.id == request_id).with_for_update()
            )
        ).scalar_one_or_none()
        if req is None:
            raise NotFoundError("Leave request not found.")
        if req.user_id == auth.user_id:
            raise ForbiddenError(
                "You cannot approve or reject your own leave request.",
                slug="self-approval-forbidden",
            )
        if not can_read_all:
            is_direct_report = (
                await session.execute(
                    select(EmployeeProfile.user_id).where(
                        EmployeeProfile.user_id == req.user_id,
                        EmployeeProfile.manager_id == auth.user_id,
                    )
                )
            ).scalar_one_or_none()
            if is_direct_report is None:
                raise ForbiddenError("Managers can only review direct reports' leave requests.")

        if req.status != "pending":
            raise ConflictError(f"Leave request is already {req.status}.")

        bal = (
            await session.execute(
                select(LeaveBalance)
                .where(
                    LeaveBalance.user_id == req.user_id,
                    LeaveBalance.leave_type_id == req.leave_type_id,
                    LeaveBalance.year == req.start_date.year,
                )
                .with_for_update()
            )
        ).scalar_one()

        bal.pending_days -= req.days_count
        if payload.decision == "approved":
            bal.used_days += req.days_count

        req.status = payload.decision
        req.reviewed_by_id = auth.user_id
        req.reviewed_at = now
        req.review_note = payload.review_note

        await record_audit_event(
            session,
            company_id=auth.company_id,
            actor_user_id=auth.user_id,
            action=f"leave.{payload.decision}",
            resource_type="leave_request",
            resource_id=req.id,
            metadata={"target_user_id": str(req.user_id), "days_count": req.days_count},
            ip_address=client_ip(request),
            request_id=getattr(request.state, "request_id", None),
        )
        return _req_resp(req)


@router.post(
    "/requests/{request_id}/cancel",
    response_model=LeaveRequestResponse,
    summary="Cancel own pending leave request and release pending days",
)
async def cancel_leave_request(
    request_id: uuid.UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(get_current_auth)],
) -> LeaveRequestResponse:
    async with tenant_db_session(auth.company_id) as session:
        req = (
            await session.execute(
                select(LeaveRequest)
                .where(LeaveRequest.id == request_id, LeaveRequest.user_id == auth.user_id)
                .with_for_update()
            )
        ).scalar_one_or_none()
        if req is None:
            raise NotFoundError("Leave request not found.")
        if req.status != "pending":
            raise ConflictError(f"Only pending requests can be cancelled (status={req.status}).")

        bal = (
            await session.execute(
                select(LeaveBalance)
                .where(
                    LeaveBalance.user_id == req.user_id,
                    LeaveBalance.leave_type_id == req.leave_type_id,
                    LeaveBalance.year == req.start_date.year,
                )
                .with_for_update()
            )
        ).scalar_one()
        bal.pending_days -= req.days_count
        req.status = "cancelled"

        await record_audit_event(
            session,
            company_id=auth.company_id,
            actor_user_id=auth.user_id,
            action="leave.cancelled",
            resource_type="leave_request",
            resource_id=req.id,
            metadata={"days_count": req.days_count},
            ip_address=client_ip(request),
            request_id=getattr(request.state, "request_id", None),
        )
        return _req_resp(req)
