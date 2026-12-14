"""Enqueue side of the Arq background jobs (docs/architecture.md §8.1, ADR-0002).

api and api-worker only ENQUEUE here; `api-jobs` (guardhub_api.jobs.worker) runs the jobs.
Jobs are serialised as JSON instead of Arq's default pickle, so nothing that can write to Redis
can make a worker unpickle arbitrary objects. Job ids are deterministic where a job must not run
twice for the same thing (e.g. one alert job per scan).
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Any  # JSON job payloads (Arq's serializer contract)

from arq.connections import ArqRedis, RedisSettings, create_pool

from guardhub_api.config import get_settings

# Function names registered in guardhub_api.jobs.worker (kept here so producers never import jobs code).
NOTIFY_SCAN = "notify_scan"
NOTIFY_PAUSED = "notify_paused"
SEND_TEST_NOTIFICATION = "send_test_notification"

_pool: ArqRedis | None = None


def serialize_job(data: dict[str, Any]) -> bytes:
    return json.dumps(data, separators=(",", ":"), default=str).encode("utf-8")


def deserialize_job(raw: bytes) -> dict[str, Any]:
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("job payload must be a JSON object")
    return data


def redis_settings() -> RedisSettings:
    settings = RedisSettings.from_dsn(get_settings().redis_url.get_secret_value())
    settings.conn_timeout = 5
    settings.conn_retries = 3
    return settings


async def get_arq() -> ArqRedis:
    global _pool  # noqa: PLW0603 — process-wide pool
    if _pool is None:
        _pool = await create_pool(
            redis_settings(), job_serializer=serialize_job, job_deserializer=deserialize_job
        )
    return _pool


def set_arq(pool: ArqRedis | None) -> None:
    """Override the pool (tests)."""
    global _pool  # noqa: PLW0603
    _pool = pool


async def close_arq() -> None:
    global _pool  # noqa: PLW0603
    if _pool is not None:
        await _pool.aclose()
        _pool = None


async def enqueue_notify_scan(scan_id: uuid.UUID) -> bool:
    """Queue the change alert for a completed project scan. False if it is already queued/done."""
    job = await (await get_arq()).enqueue_job(NOTIFY_SCAN, str(scan_id), _job_id=f"notify-scan:{scan_id}")
    return job is not None


async def enqueue_notify_paused(project_id: uuid.UUID, paused_at: datetime) -> bool:
    """Queue the "monitoring paused" alert. One job per pause (the pause time is part of the id)."""
    stamp = int(paused_at.timestamp())
    job = await (await get_arq()).enqueue_job(
        NOTIFY_PAUSED, str(project_id), _job_id=f"notify-paused:{project_id}:{stamp}"
    )
    return job is not None


async def enqueue_test_notification(user_id: uuid.UUID, channel: str) -> None:
    await (await get_arq()).enqueue_job(SEND_TEST_NOTIFICATION, str(user_id), channel)


WEBHOOK_FANOUT = "webhook_fanout"
WEBHOOK_DELIVER = "deliver_webhook"


async def enqueue_webhook_fanout(event: str, event_id: str) -> bool:
    """Queue the webhook fan-out for one event (Prompt 2 section 4). One job per event."""
    job = await (await get_arq()).enqueue_job(
        WEBHOOK_FANOUT, event, event_id, _job_id=f"webhook-fanout:{event}:{event_id}"
    )
    return job is not None


async def enqueue_webhook_delivery(delivery_id: uuid.UUID) -> bool:
    job = await (await get_arq()).enqueue_job(
        WEBHOOK_DELIVER, str(delivery_id), _job_id=f"webhook-delivery:{delivery_id}"
    )
    return job is not None


SEND_ADMIN_INVITE = "send_admin_invite"


async def enqueue_admin_invite(email: str, link: str, locale: str) -> None:
    """E-mail an admin invitation (Admin Panel gaps). The link holds the one-time token, so the
    job keeps no result in Redis once it ran (keep_result=0 in the worker)."""
    await (await get_arq()).enqueue_job(SEND_ADMIN_INVITE, email, link, locale)


SEND_PASSWORD_RESET = "send_password_reset"  # noqa: S105 - a job name, not a secret
SEND_PASSWORD_CHANGED = "send_password_changed"  # noqa: S105 - a job name, not a secret


async def enqueue_password_reset(email: str, link: str, locale: str) -> None:
    """E-mail a password reset link. The link holds the one-time token, so the job keeps no
    result in Redis once it ran (keep_result=0 in the worker)."""
    await (await get_arq()).enqueue_job(SEND_PASSWORD_RESET, email, link, locale)


async def enqueue_password_changed(email: str, forgot_link: str, locale: str) -> None:
    """E-mail the "your password was changed" notice (no secret in it)."""
    await (await get_arq()).enqueue_job(SEND_PASSWORD_CHANGED, email, forgot_link, locale)


BUILD_CUSTOMER_EXPORT = "build_customer_export"


async def enqueue_customer_export(export_id: uuid.UUID) -> bool:
    """Build one customer data export (docs/admin/tenants.md). One job per export."""
    job = await (await get_arq()).enqueue_job(
        BUILD_CUSTOMER_EXPORT, str(export_id), _job_id=f"customer-export:{export_id}"
    )
    return job is not None
