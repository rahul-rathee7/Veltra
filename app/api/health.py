"""Liveness (/health) and readiness (/ready) operational probes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.core.config import Settings, get_settings
from app.db.redis import check_redis_health
from app.db.session import check_db_health

router = APIRouter(tags=["Ops Probes"])


class HealthResponse(BaseModel):
    status: str = "ok"


class ReadinessResponse(BaseModel):
    status: str
    checks: dict[str, str]


@router.get("/health", response_model=HealthResponse, summary="Liveness probe")
async def health() -> HealthResponse:
    """Lightweight liveness check with zero external dependencies."""
    return HealthResponse(status="ok")


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    responses={503: {"model": ReadinessResponse, "description": "Dependency unavailable"}},
    summary="Readiness probe",
)
async def ready(settings: Annotated[Settings, Depends(get_settings)]) -> JSONResponse:
    """Check PostgreSQL (SELECT 1) and Redis (PING) connectivity with bounded timeouts."""
    db_ok = await check_db_health(timeout_seconds=settings.DB_HEALTH_TIMEOUT)
    redis_ok = await check_redis_health(timeout_seconds=settings.REDIS_HEALTH_TIMEOUT)

    checks = {
        "database": "ok" if db_ok else "error",
        "redis": "ok" if redis_ok else "error",
    }
    all_ok = db_ok and redis_ok

    payload = ReadinessResponse(status="ready" if all_ok else "degraded", checks=checks)
    return JSONResponse(
        status_code=status.HTTP_200_OK if all_ok else status.HTTP_503_SERVICE_UNAVAILABLE,
        content=payload.model_dump(),
    )
