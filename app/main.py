"""FastAPI application factory and lifespan management for Veltro."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Any

import structlog
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.health import router as health_router
from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging
from app.core.middleware import (
    BodySizeLimitMiddleware,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
)
from app.db.redis import close_redis, init_redis
from app.db.session import dispose_db, init_db

logger = structlog.get_logger(__name__)


def _build_lifespan(settings: Settings) -> Callable[[FastAPI], AbstractAsyncContextManager[None]]:
    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        configure_logging(log_level=settings.LOG_LEVEL, log_format=settings.LOG_FORMAT)
        logger.info("veltro_starting", env=settings.ENV, app_name=settings.APP_NAME)
        init_db(settings)
        init_redis(settings)
        try:
            yield
        finally:
            logger.info("veltro_shutting_down")
            await close_redis()
            await dispose_db()

    return lifespan


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure a FastAPI instance (supports test settings injection)."""
    cfg = settings if settings is not None else get_settings()

    # Always configure logging immediately so import-time & test errors emit structured logs
    configure_logging(log_level=cfg.LOG_LEVEL, log_format=cfg.LOG_FORMAT)

    app = FastAPI(
        title=f"{cfg.APP_NAME} API",
        description="Multi-tenant B2B Company Management System — Backend API Blueprint v1.0",
        version="0.1.0",
        docs_url="/docs" if not cfg.is_production else None,
        redoc_url="/redoc" if not cfg.is_production else None,
        openapi_url="/openapi.json" if not cfg.is_production else None,
        lifespan=_build_lifespan(cfg),
    )

    if settings is not None:
        app.dependency_overrides[get_settings] = lambda: settings

    # Middleware order (Starlette executes last-added outermost):
    # RequestContext -> SecurityHeaders -> CORS -> BodySizeLimit -> Router
    app.add_middleware(BodySizeLimitMiddleware, max_body_bytes=cfg.MAX_REQUEST_BODY_BYTES)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-Request-ID",
            "X-CSRF-Token",
            "Idempotency-Key",
            "If-None-Match",
        ],
        expose_headers=["X-Request-ID", "ETag", "X-RateLimit-Limit", "X-RateLimit-Remaining"],
    )
    app.add_middleware(SecurityHeadersMiddleware, enable_hsts=cfg.is_production)
    app.add_middleware(RequestContextMiddleware)

    register_exception_handlers(app)

    app.include_router(health_router)
    app.include_router(api_v1_router, prefix=cfg.API_V1_PREFIX)

    return app


def __getattr__(name: str) -> Any:
    """Lazily build default ASGI app for `uvicorn app.main:app` without import-time env failure."""
    if name == "app":
        return create_app()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
