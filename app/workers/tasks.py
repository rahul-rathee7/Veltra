"""ARQ background worker tasks: emails, HMAC webhooks, crons, and CSV export."""

from __future__ import annotations

import csv
import io
import json
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import structlog
from sqlalchemy import delete, select

from app.core.config import get_settings
from app.core.email import OutboundEmail, SMTPEmailSender
from app.core.security import FieldCipher
from app.db.session import public_db_session, tenant_db_session
from app.modules.auth.models import Company, EmailToken, RefreshSession, User
from app.modules.employees.models import EmployeeProfile
from app.modules.media.models import MediaFile
from app.modules.webhooks.models import WebhookDelivery, WebhookEndpoint
from app.modules.webhooks.signing import compute_backoff_seconds, sign_webhook_payload

logger = structlog.get_logger("veltro.worker")
MAX_WEBHOOK_ATTEMPTS = 6


async def send_transactional_email(
    _ctx: dict[str, Any],
    *,
    to: str,
    subject: str,
    text_body: str,
    html_body: str | None = None,
) -> None:
    """Send transactional email via SMTP/Resend adapter."""
    settings = get_settings()
    sender = SMTPEmailSender.from_settings(settings)
    await sender.send(
        OutboundEmail(to=to, subject=subject, text_body=text_body, html_body=html_body)
    )


async def deliver_webhook(
    _ctx: dict[str, Any],
    *,
    company_id: str,
    delivery_id: str,
) -> str:
    """Deliver one HMAC-SHA256 signed webhook with exponential backoff & dead-lettering."""
    cid = uuid.UUID(company_id)
    did = uuid.UUID(delivery_id)
    settings = get_settings()
    cipher = FieldCipher.from_settings(settings)
    now = datetime.now(UTC)
    ts = int(time.time())

    async with tenant_db_session(cid) as session:
        delivery = (
            await session.execute(
                select(WebhookDelivery).where(WebhookDelivery.id == did).with_for_update()
            )
        ).scalar_one_or_none()
        if delivery is None or delivery.status in ("delivered", "dead"):
            return "skipped"

        ep = (
            await session.execute(
                select(WebhookEndpoint).where(WebhookEndpoint.id == delivery.endpoint_id)
            )
        ).scalar_one_or_none()
        if ep is None or not ep.is_active:
            delivery.status = "dead"
            delivery.last_error = "Endpoint deleted or inactive"
            return "dead"

        secret = cipher.decrypt(ep.secret_enc, associated_data=f"wh:{cid}:{ep.id}".encode("ascii"))
        raw_body = json.dumps(delivery.payload, separators=(",", ":"), sort_keys=True)
        signature = sign_webhook_payload(secret=secret, timestamp=ts, raw_body=raw_body)
        target_url = ep.url
        event_type = delivery.event_type

    # Perform outbound HTTP POST OUTSIDE the DB transaction (never hold DB lock during I/O!)
    status_code: int | None = None
    error_msg: str | None = None
    succeeded = False
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                target_url,
                content=raw_body.encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-Veltro-Event": event_type,
                    "X-Veltro-Delivery-Id": str(did),
                    "X-Veltro-Timestamp": str(ts),
                    "X-Veltro-Signature": signature,
                },
            )
            status_code = resp.status_code
            succeeded = 200 <= resp.status_code < 300
            if not succeeded:
                error_msg = f"HTTP {resp.status_code}"
    except Exception as exc:
        error_msg = f"{type(exc).__name__}: {exc}"[:480]

    async with tenant_db_session(cid) as session:
        delivery = (
            await session.execute(
                select(WebhookDelivery).where(WebhookDelivery.id == did).with_for_update()
            )
        ).scalar_one_or_none()
        if delivery is None:
            return "missing"

        delivery.attempts += 1
        delivery.signature = signature
        delivery.last_status_code = status_code
        delivery.last_error = None if succeeded else error_msg

        if succeeded:
            delivery.status = "delivered"
            delivery.delivered_at = now
            delivery.next_retry_at = None
            return "delivered"

        if delivery.attempts >= MAX_WEBHOOK_ATTEMPTS:
            delivery.status = "dead"
            delivery.next_retry_at = None
            logger.warning("webhook_dead_letter", company_id=company_id, delivery_id=delivery_id)
            return "dead"

        backoff = compute_backoff_seconds(delivery.attempts)
        delivery.status = "retrying"
        delivery.next_retry_at = now + timedelta(seconds=backoff)
        return "retrying"


async def cleanup_expired_tokens(_ctx: dict[str, Any]) -> dict[str, int]:
    """Daily cron (03:00 UTC): purge expired refresh_sessions & email_tokens per tenant."""
    now = datetime.now(UTC)
    purged_sessions = 0
    purged_tokens = 0

    async with public_db_session() as db:
        company_ids = list((await db.execute(select(Company.id))).scalars().all())

    for cid in company_ids:
        async with tenant_db_session(cid) as session:
            r1 = await session.execute(
                delete(RefreshSession).where(RefreshSession.expires_at < now)
            )
            r2 = await session.execute(delete(EmailToken).where(EmailToken.expires_at < now))
            purged_sessions += int(getattr(r1, "rowcount", 0) or 0)
            purged_tokens += int(getattr(r2, "rowcount", 0) or 0)

    logger.info(
        "cleanup_expired_tokens_done",
        purged_sessions=purged_sessions,
        purged_tokens=purged_tokens,
    )
    return {"purged_sessions": purged_sessions, "purged_tokens": purged_tokens}


async def cleanup_orphan_media(_ctx: dict[str, Any]) -> dict[str, int]:
    """Daily cron (04:00 UTC): remove unattached media rows older than 24h."""
    cutoff = datetime.now(UTC) - timedelta(hours=24)
    deleted_count = 0

    async with public_db_session() as db:
        company_ids = list((await db.execute(select(Company.id))).scalars().all())

    for cid in company_ids:
        async with tenant_db_session(cid) as session:
            res = await session.execute(
                delete(MediaFile).where(
                    MediaFile.is_attached.is_(False),
                    MediaFile.created_at < cutoff,
                )
            )
            deleted_count += int(getattr(res, "rowcount", 0) or 0)

    logger.info("cleanup_orphan_media_done", deleted_count=deleted_count)
    return {"deleted_count": deleted_count}


async def export_employees_csv(
    _ctx: dict[str, Any],
    *,
    company_id: str,
    include_sensitive: bool = False,
) -> str:
    """Generate an RBAC-respecting CSV export of company employees off-thread."""
    cid = uuid.UUID(company_id)
    cipher = FieldCipher.from_settings(get_settings())
    buf = io.StringIO()
    writer = csv.writer(buf)

    headers = ["id", "full_name", "email", "role", "job_title", "employee_code", "status"]
    if include_sensitive:
        headers.extend(["salary", "tax_id"])
    writer.writerow(headers)

    async with tenant_db_session(cid) as session:
        rows = (
            await session.execute(
                select(User, EmployeeProfile)
                .outerjoin(EmployeeProfile, EmployeeProfile.user_id == User.id)
                .where(User.deleted_at.is_(None))
                .order_by(User.full_name.asc())
            )
        ).all()
        for user, profile in rows:
            row = [
                str(user.id),
                user.full_name,
                user.email,
                user.role.name,
                profile.job_title if profile else "",
                profile.employee_code if profile else "",
                profile.employment_status if profile else "active",
            ]
            if include_sensitive:
                aad = f"emp:{cid}:{user.id}".encode("ascii")
                sal = (
                    cipher.decrypt(profile.salary_enc, associated_data=aad)
                    if profile and profile.salary_enc
                    else ""
                )
                tax = (
                    cipher.decrypt(profile.tax_id_enc, associated_data=aad)
                    if profile and profile.tax_id_enc
                    else ""
                )
                row.extend([sal, tax])
            writer.writerow(row)

    return buf.getvalue()
