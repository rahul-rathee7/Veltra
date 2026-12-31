"""Unit tests for probes, middleware headers, body size guard, and RFC 9457 errors."""

from __future__ import annotations

import uuid
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI
from httpx import AsyncClient
from pydantic import BaseModel

from app.core.exceptions import PROBLEM_MEDIA_TYPE, ConflictError


async def test_health_liveness_and_security_headers(client: AsyncClient) -> None:
    resp = await client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}

    # Request ID generated + baseline OWASP headers attached
    assert uuid.UUID(resp.headers["x-request-id"])
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert "default-src 'none'" in resp.headers["content-security-policy"]


async def test_request_id_echoed_when_valid_uuid(client: AsyncClient) -> None:
    req_id = str(uuid.uuid4())
    resp = await client.get("/health", headers={"X-Request-ID": req_id})
    assert resp.headers["x-request-id"] == req_id


async def test_ready_returns_200_when_db_and_redis_ok(client: AsyncClient) -> None:
    with (
        patch("app.api.health.check_db_health", new=AsyncMock(return_value=True)),
        patch("app.api.health.check_redis_health", new=AsyncMock(return_value=True)),
    ):
        resp = await client.get("/ready")

    assert resp.status_code == 200
    assert resp.json() == {"status": "ready", "checks": {"database": "ok", "redis": "ok"}}


async def test_ready_returns_503_when_dependency_fails(client: AsyncClient) -> None:
    with (
        patch("app.api.health.check_db_health", new=AsyncMock(return_value=True)),
        patch("app.api.health.check_redis_health", new=AsyncMock(return_value=False)),
    ):
        resp = await client.get("/ready")

    assert resp.status_code == 503
    assert resp.json() == {"status": "degraded", "checks": {"database": "ok", "redis": "error"}}


async def test_body_size_limit_returns_rfc9457_413(client: AsyncClient) -> None:
    # test_settings sets MAX_REQUEST_BODY_BYTES=4096
    resp = await client.post("/health", content=b"x" * 5000)
    assert resp.status_code == 413
    assert resp.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
    body = resp.json()
    assert body["status"] == 413
    assert body["type"] == "https://veltro.dev/errors/payload-too-large"
    assert body["request_id"] == resp.headers["x-request-id"]


async def test_rfc9457_problem_validation_and_unhandled_errors(
    app: FastAPI,
    client: AsyncClient,
) -> None:
    class SamplePayload(BaseModel):
        days: int

    @app.post("/_test/conflict")
    async def _conflict() -> None:
        raise ConflictError(
            "Requested 5 days; only 3 available.",
            slug="insufficient-leave",
            title="Insufficient Leave Balance",
        )

    @app.post("/_test/validate")
    async def _validate(payload: SamplePayload) -> dict[str, int]:
        return {"days": payload.days}

    @app.get("/_test/boom")
    async def _boom() -> None:
        raise RuntimeError("secret internal stack detail")

    # Domain ProblemError
    r1 = await client.post("/_test/conflict")
    assert r1.status_code == 409
    assert r1.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
    b1 = r1.json()
    assert b1["type"] == "https://veltro.dev/errors/insufficient-leave"
    assert b1["title"] == "Insufficient Leave Balance"
    assert b1["detail"] == "Requested 5 days; only 3 available."
    assert b1["request_id"] == r1.headers["x-request-id"]

    # Pydantic validation error
    r2 = await client.post("/_test/validate", json={"days": "not-an-int"})
    assert r2.status_code == 422
    assert r2.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
    b2 = r2.json()
    assert b2["type"] == "https://veltro.dev/errors/validation-error"
    assert len(b2["errors"]) == 1

    # Unexpected exception never leaks internal message
    r3 = await client.get("/_test/boom")
    assert r3.status_code == 500
    assert r3.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
    b3 = r3.json()
    assert "secret internal" not in b3["detail"]
    assert b3["request_id"] == r3.headers["x-request-id"]
