"""ARQ WorkerSettings with Redis broker, lifecycle hooks & daily UTC cron schedules."""

from __future__ import annotations

from typing import Any

import structlog
from arq import cron
from arq.connections import RedisSettings

from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db.redis import close_redis, init_redis
from app.db.session import dispose_db, init_db
from app.workers.tasks import (
    cleanup_expired_tokens,
    cleanup_orphan_media,
    deliver_webhook,
    export_employees_csv,
    send_transactional_email,
)

logger = structlog.get_logger("veltro.worker")


async def on_startup(_ctx: dict[str, Any]) -> None:
    settings = get_settings()
    configure_logging(log_level=settings.LOG_LEVEL, log_format=settings.LOG_FORMAT)
    init_db(settings)
    init_redis(settings)
    logger.info("arq_worker_started", env=settings.ENV)


async def on_shutdown(_ctx: dict[str, Any]) -> None:
    await close_redis()
    await dispose_db()
    logger.info("arq_worker_stopped")


class WorkerSettings:
    """Entrypoint for `arq app.workers.settings.WorkerSettings`."""

    functions = [
        send_transactional_email,
        deliver_webhook,
        export_employees_csv,
    ]
    cron_jobs = [
        cron(cleanup_expired_tokens, hour=3, minute=0),  # type: ignore[arg-type]
        cron(cleanup_orphan_media, hour=4, minute=0),  # type: ignore[arg-type]
    ]
    on_startup = on_startup
    on_shutdown = on_shutdown
    max_tries = 5
    redis_settings = RedisSettings.from_dsn(get_settings().REDIS_URL)
