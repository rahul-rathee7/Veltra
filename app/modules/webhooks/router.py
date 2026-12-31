"""Webhook management endpoints (/api/v1/webhooks) — Admin+ only."""

from __future__ import annotations

import json
import time
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field
from sqlalchemy import and_, or_, select

from app.core.exceptions import NotFoundError
from app.core.pagination import CursorPage, decode_cursor, encode_cursor
from app.core.security import FieldCipher, generate_opaque_token
from app.db.session import tenant_db_session
from app.modules.audit.service import record_audit_event
from app.modules.auth.dependencies import AuthContext, client_ip, get_field_cipher
from app.modules.rbac.service import require_permissions
from app.modules.webhooks.models import WebhookDelivery, WebhookEndpoint
from app.modules.webhooks.signing import sign_webhook_payload

router = APIRouter(prefix="/webhooks", tags=["Webhooks"])


class WebhookCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: AnyHttpUrl
    events: list[str] = Field(min_length=1, max_length=20)


class WebhookResponse(BaseModel):
    id: uuid.UUID
    url: str
    events: list[str]
    is_active: bool
    created_at: datetime


class WebhookCreatedResponse(WebhookResponse):
    signing_secret: str  # Returned ONCE on creation — encrypted at rest afterwards


class WebhookDeliveryResponse(BaseModel):
    id: uuid.UUID
    endpoint_id: uuid.UUID
    event_type: str
    signature: str
    attempts: int
    status: str
    last_status_code: int | None
    last_error: str | None
    next_retry_at: datetime | None
    delivered_at: datetime | None
    created_at: datetime


def _aad(company_id: uuid.UUID, endpoint_id: uuid.UUID) -> bytes:
    return f"wh:{company_id}:{endpoint_id}".encode("ascii")


@router.post(
    "",
    response_model=WebhookCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register outbound HMAC-SHA256 webhook endpoint (Admin+)",
)
async def create_webhook(
    payload: WebhookCreateRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("webhook:manage"))],
    cipher: Annotated[FieldCipher, Depends(get_field_cipher)],
) -> WebhookCreatedResponse:
    endpoint_id = uuid.uuid4()
    plain_secret = f"whsec_{generate_opaque_token(24)}"
    secret_enc = cipher.encrypt(plain_secret, associated_data=_aad(auth.company_id, endpoint_id))
    clean_events = sorted({e.strip() for e in payload.events if e.strip()})

    async with tenant_db_session(auth.company_id) as session:
        ep = WebhookEndpoint(
            id=endpoint_id,
            company_id=auth.company_id,
            url=str(payload.url),
            secret_enc=secret_enc,
            events=clean_events,
            is_active=True,
        )
        session.add(ep)
        await session.flush()

        await record_audit_event(
            session,
            company_id=auth.company_id,
            actor_user_id=auth.user_id,
            action="webhook.created",
            resource_type="webhook",
            resource_id=ep.id,
            metadata={"url": ep.url, "events": clean_events},
            ip_address=client_ip(request),
            request_id=getattr(request.state, "request_id", None),
        )
        return WebhookCreatedResponse(
            id=ep.id,
            url=ep.url,
            events=ep.events,
            is_active=ep.is_active,
            created_at=ep.created_at,
            signing_secret=plain_secret,
        )


@router.get("", response_model=list[WebhookResponse], summary="List webhook endpoints (Admin+)")
async def list_webhooks(
    auth: Annotated[AuthContext, Depends(require_permissions("webhook:manage"))],
) -> list[WebhookResponse]:
    async with tenant_db_session(auth.company_id) as session:
        rows = (
            (
                await session.execute(
                    select(WebhookEndpoint).order_by(WebhookEndpoint.created_at.desc())
                )
            )
            .scalars()
            .all()
        )
        return [
            WebhookResponse(
                id=ep.id,
                url=ep.url,
                events=ep.events,
                is_active=ep.is_active,
                created_at=ep.created_at,
            )
            for ep in rows
        ]


@router.delete(
    "/{endpoint_id}",
    response_model=dict[str, str],
    summary="Delete webhook endpoint (Admin+)",
)
async def delete_webhook(
    endpoint_id: uuid.UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_permissions("webhook:manage"))],
) -> dict[str, str]:
    async with tenant_db_session(auth.company_id) as session:
        ep = (
            await session.execute(select(WebhookEndpoint).where(WebhookEndpoint.id == endpoint_id))
        ).scalar_one_or_none()
        if ep is None:
            raise NotFoundError("Webhook endpoint not found.")
        await session.delete(ep)
        await record_audit_event(
            session,
            company_id=auth.company_id,
            actor_user_id=auth.user_id,
            action="webhook.deleted",
            resource_type="webhook",
            resource_id=endpoint_id,
            metadata={"url": ep.url},
            ip_address=client_ip(request),
            request_id=getattr(request.state, "request_id", None),
        )
    return {"message": "Webhook endpoint deleted."}


@router.post(
    "/{endpoint_id}/test",
    response_model=WebhookDeliveryResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Queue a signed HMAC-SHA256 test webhook delivery (Admin+)",
)
async def test_webhook(
    endpoint_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_permissions("webhook:manage"))],
    cipher: Annotated[FieldCipher, Depends(get_field_cipher)],
) -> WebhookDeliveryResponse:
    ts = int(time.time())
    payload_dict: dict[str, Any] = {
        "event": "webhook.test",
        "company_id": str(auth.company_id),
        "timestamp": datetime.now(UTC).isoformat(),
        "data": {"message": "Hello from Veltro!"},
    }
    raw_body = json.dumps(payload_dict, separators=(",", ":"), sort_keys=True)

    async with tenant_db_session(auth.company_id) as session:
        ep = (
            await session.execute(select(WebhookEndpoint).where(WebhookEndpoint.id == endpoint_id))
        ).scalar_one_or_none()
        if ep is None:
            raise NotFoundError("Webhook endpoint not found.")
        secret = cipher.decrypt(ep.secret_enc, associated_data=_aad(auth.company_id, ep.id))
        sig = sign_webhook_payload(secret=secret, timestamp=ts, raw_body=raw_body)

        delivery = WebhookDelivery(
            id=uuid.uuid4(),
            company_id=auth.company_id,
            endpoint_id=ep.id,
            event_type="webhook.test",
            payload=payload_dict,
            signature=sig,
            attempts=0,
            status="pending",
        )
        session.add(delivery)
        await session.flush()
        return WebhookDeliveryResponse(
            id=delivery.id,
            endpoint_id=delivery.endpoint_id,
            event_type=delivery.event_type,
            signature=delivery.signature,
            attempts=delivery.attempts,
            status=delivery.status,
            last_status_code=delivery.last_status_code,
            last_error=delivery.last_error,
            next_retry_at=delivery.next_retry_at,
            delivered_at=delivery.delivered_at,
            created_at=delivery.created_at,
        )


@router.get(
    "/deliveries",
    response_model=CursorPage[WebhookDeliveryResponse],
    summary="List webhook delivery logs (Admin+, cursor-paginated)",
)
async def list_deliveries(
    auth: Annotated[AuthContext, Depends(require_permissions("webhook:manage"))],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    cursor: Annotated[str | None, Query()] = None,
    endpoint_id: Annotated[uuid.UUID | None, Query()] = None,
) -> CursorPage[WebhookDeliveryResponse]:
    async with tenant_db_session(auth.company_id) as session:
        stmt = select(WebhookDelivery)
        if endpoint_id is not None:
            stmt = stmt.where(WebhookDelivery.endpoint_id == endpoint_id)
        if cursor:
            c_ts, c_id = decode_cursor(cursor)
            stmt = stmt.where(
                or_(
                    WebhookDelivery.created_at < c_ts,
                    and_(WebhookDelivery.created_at == c_ts, WebhookDelivery.id < c_id),
                )
            )
        stmt = stmt.order_by(WebhookDelivery.created_at.desc(), WebhookDelivery.id.desc()).limit(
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
            items=[
                WebhookDeliveryResponse(
                    id=d.id,
                    endpoint_id=d.endpoint_id,
                    event_type=d.event_type,
                    signature=d.signature,
                    attempts=d.attempts,
                    status=d.status,
                    last_status_code=d.last_status_code,
                    last_error=d.last_error,
                    next_retry_at=d.next_retry_at,
                    delivered_at=d.delivered_at,
                    created_at=d.created_at,
                )
                for d in page_rows
            ],
            next_cursor=next_cursor,
            has_more=has_more,
            limit=limit,
        )
