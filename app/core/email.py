"""Thin transactional email adapter (Mailpit SMTP locally, swappable for Resend/Brevo)."""

from __future__ import annotations

import asyncio
import smtplib
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Protocol

import structlog

from app.core.config import Settings

logger = structlog.get_logger(__name__)


@dataclass(frozen=True)
class OutboundEmail:
    to: str
    subject: str
    text_body: str
    html_body: str | None = None


class EmailSender(Protocol):
    async def send(self, message: OutboundEmail) -> None: ...


class SMTPEmailSender:
    """Async wrapper over stdlib SMTP (works natively with Mailpit in Docker Compose)."""

    def __init__(self, *, host: str, port: int, from_address: str) -> None:
        self._host = host
        self._port = port
        self._from_address = from_address

    @classmethod
    def from_settings(cls, settings: Settings) -> SMTPEmailSender:
        return cls(
            host=settings.SMTP_HOST,
            port=settings.SMTP_PORT,
            from_address=settings.EMAIL_FROM,
        )

    def _send_sync(self, message: OutboundEmail) -> None:
        msg = EmailMessage()
        msg["From"] = self._from_address
        msg["To"] = message.to
        msg["Subject"] = message.subject
        msg.set_content(message.text_body)
        if message.html_body:
            msg.add_alternative(message.html_body, subtype="html")
        with smtplib.SMTP(self._host, self._port, timeout=5) as smtp:
            smtp.send_message(msg)

    async def send(self, message: OutboundEmail) -> None:
        try:
            await asyncio.to_thread(self._send_sync, message)
        except Exception as exc:
            # In Phase 5, ARQ worker handles durable retries with exponential backoff.
            logger.warning("email_send_failed", to=message.to, error=type(exc).__name__)


class InMemoryEmailSender:
    """Captures sent emails in memory for unit/integration test assertions."""

    def __init__(self) -> None:
        self.sent: list[OutboundEmail] = []

    async def send(self, message: OutboundEmail) -> None:
        self.sent.append(message)
