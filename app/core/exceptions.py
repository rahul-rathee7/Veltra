"""RFC 9457 Problem Details error model and FastAPI exception handlers."""

from __future__ import annotations

from typing import Any

import structlog
from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

PROBLEM_MEDIA_TYPE = "application/problem+json"
PROBLEM_TYPE_BASE = "https://veltro.dev/errors"

logger = structlog.get_logger(__name__)


def _current_request_id(request: Request) -> str | None:
    req_id: str | None = getattr(request.state, "request_id", None)
    return req_id


def build_problem_response(
    *,
    request: Request,
    status_code: int,
    slug: str,
    title: str,
    detail: str,
    extra: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """Construct a standardized RFC 9457 application/problem+json response."""
    request_id = _current_request_id(request)
    payload: dict[str, Any] = {
        "type": f"{PROBLEM_TYPE_BASE}/{slug}",
        "title": title,
        "status": status_code,
        "detail": detail,
        "instance": str(request.url.path),
        "request_id": request_id,
    }
    if extra:
        payload.update(extra)
    response_headers = dict(headers) if headers else {}
    if request_id and not any(k.lower() == "x-request-id" for k in response_headers):
        response_headers["X-Request-ID"] = request_id
    return JSONResponse(
        status_code=status_code,
        content=payload,
        media_type=PROBLEM_MEDIA_TYPE,
        headers=response_headers or None,
    )


class ProblemError(Exception):
    """Base application exception rendered as RFC 9457 Problem Details."""

    status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    slug: str = "internal-error"
    title: str = "Internal Server Error"

    def __init__(
        self,
        detail: str | None = None,
        *,
        status_code: int | None = None,
        slug: str | None = None,
        title: str | None = None,
        extra: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code if status_code is not None else self.__class__.status_code
        self.slug = slug if slug is not None else self.__class__.slug
        self.title = title if title is not None else self.__class__.title
        self.detail = detail if detail is not None else self.title
        self.extra = extra
        self.headers = headers
        super().__init__(self.detail)


class BadRequestError(ProblemError):
    status_code = status.HTTP_400_BAD_REQUEST
    slug = "bad-request"
    title = "Bad Request"


class UnauthorizedError(ProblemError):
    status_code = status.HTTP_401_UNAUTHORIZED
    slug = "unauthorized"
    title = "Unauthorized"


class ForbiddenError(ProblemError):
    status_code = status.HTTP_403_FORBIDDEN
    slug = "forbidden"
    title = "Forbidden"


class NotFoundError(ProblemError):
    status_code = status.HTTP_404_NOT_FOUND
    slug = "not-found"
    title = "Not Found"


class ConflictError(ProblemError):
    status_code = status.HTTP_409_CONFLICT
    slug = "conflict"
    title = "Conflict"


class PayloadTooLargeError(ProblemError):
    status_code = status.HTTP_413_CONTENT_TOO_LARGE
    slug = "payload-too-large"
    title = "Payload Too Large"


class RateLimitedError(ProblemError):
    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    slug = "rate-limited"
    title = "Too Many Requests"


class ServiceUnavailableError(ProblemError):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    slug = "service-unavailable"
    title = "Service Unavailable"


def register_exception_handlers(app: FastAPI) -> None:
    """Register global RFC 9457 exception handlers on the FastAPI app."""

    @app.exception_handler(ProblemError)
    async def handle_problem_error(request: Request, exc: ProblemError) -> JSONResponse:
        return build_problem_response(
            request=request,
            status_code=exc.status_code,
            slug=exc.slug,
            title=exc.title,
            detail=exc.detail,
            extra=exc.extra,
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        errors = [
            {
                "loc": [str(part) for part in err.get("loc", ())],
                "msg": err.get("msg", "Invalid value"),
                "type": err.get("type", "value_error"),
            }
            for err in exc.errors()
        ]
        return build_problem_response(
            request=request,
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            slug="validation-error",
            title="Validation Failed",
            detail="One or more request fields failed validation.",
            extra={"errors": errors},
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        request: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, str) else "HTTP error occurred."
        slug_map = {
            400: ("bad-request", "Bad Request"),
            401: ("unauthorized", "Unauthorized"),
            403: ("forbidden", "Forbidden"),
            404: ("not-found", "Not Found"),
            405: ("method-not-allowed", "Method Not Allowed"),
            409: ("conflict", "Conflict"),
            413: ("payload-too-large", "Payload Too Large"),
            429: ("rate-limited", "Too Many Requests"),
        }
        slug, title = slug_map.get(exc.status_code, ("http-error", f"HTTP {exc.status_code}"))
        headers = dict(exc.headers) if exc.headers else None
        return build_problem_response(
            request=request,
            status_code=exc.status_code,
            slug=slug,
            title=title,
            detail=detail,
            headers=headers,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled_exception", error_type=type(exc).__name__)
        return build_problem_response(
            request=request,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            slug="internal-error",
            title="Internal Server Error",
            detail="An unexpected error occurred. Please reference request_id if reporting.",
        )
