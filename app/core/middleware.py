"""HTTP middleware stack: Request ID/logging, security headers, body size guard."""

from __future__ import annotations

import time
import uuid

import structlog
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.exceptions import build_problem_response

logger = structlog.get_logger("veltro.http")

REQUEST_ID_HEADER = "X-Request-ID"
MAX_REQUEST_ID_LEN = 64


def _resolve_request_id(headers: Headers) -> str:
    candidate = headers.get(REQUEST_ID_HEADER)
    if candidate and len(candidate) <= MAX_REQUEST_ID_LEN:
        try:
            return str(uuid.UUID(candidate))
        except ValueError:
            pass
    return str(uuid.uuid4())


class RequestContextMiddleware:
    """Bind X-Request-ID to request state & structlog context, emit access logs."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        request_id = _resolve_request_id(headers)

        state = scope.setdefault("state", {})
        state["request_id"] = request_id

        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(request_id=request_id)

        start = time.perf_counter()
        status_code = 500

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                raw_headers = list(message.get("headers", []))
                header_key = REQUEST_ID_HEADER.lower().encode("latin-1")
                if not any(name.lower() == header_key for name, _ in raw_headers):
                    raw_headers.append((header_key, request_id.encode("latin-1")))
                message["headers"] = raw_headers
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            logger.info(
                "http_request",
                method=scope.get("method"),
                path=scope.get("path"),
                status=status_code,
                latency_ms=latency_ms,
            )
            structlog.contextvars.clear_contextvars()


class SecurityHeadersMiddleware:
    """Attach baseline OWASP security headers to every HTTP response."""

    def __init__(self, app: ASGIApp, *, enable_hsts: bool = False) -> None:
        self.app = app
        self._headers: list[tuple[bytes, bytes]] = [
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"strict-origin-when-cross-origin"),
            (
                b"permissions-policy",
                b"camera=(), microphone=(), geolocation=(), payment=()",
            ),
            (
                b"content-security-policy",
                b"default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
            ),
        ]
        if enable_hsts:
            self._headers.append(
                (b"strict-transport-security", b"max-age=63072000; includeSubDomains; preload")
            )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                raw_headers = list(message.get("headers", []))
                existing = {name.lower() for name, _ in raw_headers}
                # Leave Swagger/OpenAPI HTML usable outside strict CSP
                path: str = scope.get("path", "")
                is_docs = path in ("/docs", "/redoc", "/openapi.json")
                for name, value in self._headers:
                    if is_docs and name == b"content-security-policy":
                        continue
                    if name not in existing:
                        raw_headers.append((name, value))
                message["headers"] = raw_headers
            await send(message)

        await self.app(scope, receive, send_wrapper)


class BodySizeLimitMiddleware:
    """Reject oversized HTTP request bodies with RFC 9457 413."""

    def __init__(self, app: ASGIApp, *, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        content_length = headers.get("content-length")
        if content_length is not None:
            try:
                parsed_length = int(content_length)
            except ValueError:
                parsed_length = 0
            if parsed_length > self.max_body_bytes:
                request = Request(scope, receive=receive)
                response = build_problem_response(
                    request=request,
                    status_code=413,
                    slug="payload-too-large",
                    title="Payload Too Large",
                    detail=(
                        f"Request body exceeds maximum allowed size of {self.max_body_bytes} bytes."
                    ),
                )
                await response(scope, receive, send)
                return

        await self.app(scope, receive, send)
