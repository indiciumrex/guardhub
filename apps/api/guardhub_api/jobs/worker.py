"""Arq worker for the `api-jobs` service (docs/architecture.md §8.1). Run: `python -m guardhub_api.jobs`.

Registered work lives in two lists, one line per job:
- `FUNCTIONS`: jobs that are enqueued (`notify_scan` by api-worker after a project scan completes,
  `notify_paused` by the scheduler, `send_test_notification` by the API);
- `CRON_JOBS`: periodic jobs (`enqueue_due_scans` every 5 minutes, daily trusted-domain re-proof
  and active request log retention). Cron jobs are `unique`: one
  run per tick even with several workers (e.g. two colours during a blue/green switch).
Jobs are JSON-serialised (no pickle), retries are bounded, and every job is idempotent.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from typing import Any  # Arq's job context is an untyped dict

from arq import Retry, cron, func
from arq.cron import CronJob
from arq.worker import Function

from guardhub_api.active.jobs import purge_active_request_log
from guardhub_api.admin import invite_mail
from guardhub_api.admin import support as support_access
from guardhub_api.admin.trusted_domains.jobs import recheck_trusted_domains
from guardhub_api.alerts import notifier
from guardhub_api.alerts.delivery import EmailNotConfiguredError
from guardhub_api.auth import reset_mail
from guardhub_api.billing import service as billing
from guardhub_api.common.logging import configure_logging
from guardhub_api.common.redis import close_redis, get_redis
from guardhub_api.config import get_settings
from guardhub_api.db.session import dispose_engine
from guardhub_api.jobs import client, scheduler
from guardhub_api.opsalerts import service as ops_alerts
from guardhub_api.reports import service as reports
from guardhub_api.tenants import exports as customer_exports
from guardhub_api.webhooks import service as webhooks

NOTIFY_MAX_TRIES = notifier.MAX_ATTEMPTS
NOTIFY_RETRY_BASE_SECONDS = 30
EVERY_5_MINUTES = set(range(0, 60, 5))

JobContext = dict[str, Any]


def retry_delay_seconds(job_try: int) -> int:
    """30 s, 2 min, 8 min, …: exponential backoff between alert attempts."""
    return int(NOTIFY_RETRY_BASE_SECONDS * 4 ** max(0, job_try - 1))


def _final_try(ctx: JobContext) -> bool:
    return int(ctx.get("job_try", 1)) >= NOTIFY_MAX_TRIES


def _retry(ctx: JobContext) -> Retry:
    return Retry(defer=retry_delay_seconds(int(ctx.get("job_try", 1))))


async def enqueue_due_scans(ctx: JobContext) -> dict[str, int]:
    report = await scheduler.enqueue_due_scans(get_redis())
    return report.as_log()


async def notify_scan(ctx: JobContext, scan_id: str) -> str:
    outcome = await notifier.notify_scan(uuid.UUID(scan_id), final_try=_final_try(ctx))
    if outcome == "retry":
        raise _retry(ctx)
    return outcome


async def notify_paused(ctx: JobContext, project_id: str) -> str:
    outcome = await notifier.notify_paused(
        uuid.UUID(project_id), job_id=str(ctx.get("job_id", "")), final_try=_final_try(ctx)
    )
    if outcome == "retry":
        raise _retry(ctx)
    return outcome


async def send_test_notification(ctx: JobContext, user_id: str, channel: str) -> str:
    if channel not in ("email", "slack"):
        return "not_applicable"
    return await notifier.send_test(uuid.UUID(user_id), channel, job_id=str(ctx.get("job_id", "")))


async def evaluate_ops_alerts(ctx: JobContext) -> dict[str, int]:
    """Admin operational alerts (Prompt 2 §2): one pass over every rule, every minute."""
    return await ops_alerts.evaluate(get_redis())


async def send_scheduled_reports(ctx: JobContext) -> dict[str, int]:
    """Admin report summaries (Prompt 2 §3): weekly on Mondays, monthly on the 1st."""
    return await reports.send_scheduled()


async def webhook_fanout(ctx: JobContext, event: str, event_id: str) -> int:
    """Signed webhooks (Prompt 2 section 4): one delivery per subscribed webhook, then queue each."""
    created = await webhooks.fan_out(event, event_id)  # type: ignore[arg-type]
    for delivery_id in created:
        await client.enqueue_webhook_delivery(delivery_id)
    return len(created)


async def deliver_webhook(ctx: JobContext, delivery_id: str) -> str:
    outcome = await webhooks.deliver(uuid.UUID(delivery_id), final_try=_final_try(ctx))
    if outcome == "retry":
        raise _retry(ctx)
    return outcome


async def send_admin_invite(ctx: JobContext, email: str, link: str, locale: str) -> str:
    """The admin invitation e-mail. Retried on SMTP errors; never kept as a job result."""
    try:
        await invite_mail.send(email, link, locale)
    except EmailNotConfiguredError:
        return "email_not_configured"
    except Exception as exc:
        if _final_try(ctx):
            return f"failed:{type(exc).__name__}"
        raise _retry(ctx) from exc
    return "sent"


async def _send_once(ctx: JobContext, send: Callable[[], Awaitable[None]]) -> str:
    """One e-mail: retried on SMTP errors, "email_not_configured" when there is no SMTP."""
    try:
        await send()
    except EmailNotConfiguredError:
        return "email_not_configured"
    except Exception as exc:
        if _final_try(ctx):
            return f"failed:{type(exc).__name__}"
        raise _retry(ctx) from exc
    return "sent"


async def send_password_reset(ctx: JobContext, email: str, link: str, locale: str) -> str:
    """A password reset link (30 minutes, single use). Never kept as a job result."""
    return await _send_once(ctx, lambda: reset_mail.send_reset(email, link, locale))


async def send_password_changed(ctx: JobContext, email: str, forgot_link: str, locale: str) -> str:
    """The "your password was changed" notice after a reset."""
    return await _send_once(ctx, lambda: reset_mail.send_changed(email, forgot_link, locale))


async def end_expired_trials(ctx: JobContext) -> int:
    """Phase 5C: trials past their end go back to the free plan (audited)."""
    return await billing.end_expired_trials()


async def build_customer_export(ctx: JobContext, export_id: str) -> str:
    """A customer's data export (docs/admin/tenants.md); idempotent (only a pending one is built)."""
    return await customer_exports.build(uuid.UUID(export_id))


async def purge_customer_exports(ctx: JobContext) -> int:
    """Exports are downloadable for 7 days; then the file is deleted."""
    return await customer_exports.purge_expired()


async def record_support_expiries(ctx: JobContext) -> int:
    """docs/admin/support-access.md: audit `support.expired` once per ended grant (the database
    stops honouring a grant at its end time either way)."""
    return await support_access.record_expiries()


async def startup(ctx: JobContext) -> None:
    configure_logging(get_settings().log_level)


async def shutdown(ctx: JobContext) -> None:
    await client.close_arq()
    await close_redis()
    await dispose_engine()


FUNCTIONS: list[Function] = [
    func(notify_scan, max_tries=NOTIFY_MAX_TRIES, timeout=120),
    func(notify_paused, max_tries=NOTIFY_MAX_TRIES, timeout=120),
    func(send_test_notification, max_tries=1, timeout=60),
    func(send_admin_invite, max_tries=3, timeout=60, keep_result=0),  # the link is a secret
    func(send_password_reset, max_tries=3, timeout=60, keep_result=0),  # the link is a secret
    func(send_password_changed, max_tries=3, timeout=60, keep_result=0),
    func(webhook_fanout, max_tries=3, timeout=60),
    func(deliver_webhook, max_tries=NOTIFY_MAX_TRIES, timeout=60),
    func(build_customer_export, max_tries=1, timeout=280, keep_result=0),
]

CRON_JOBS: list[CronJob] = [
    # Phase 5C: end expired trials once a day
    cron(end_expired_trials, hour={0}, minute={15}, second=0, unique=True, run_at_startup=False, timeout=300),
    # Prompt 2 §3: scheduled admin report summaries (06:05 UTC; due weekly / monthly)
    cron(
        send_scheduled_reports, hour={6}, minute={5}, second=0, unique=True, run_at_startup=False, timeout=600
    ),
    # Prompt 2 §2: admin operational alerts (critical findings, scan failures, scanner, API 5xx)
    cron(evaluate_ops_alerts, second=0, unique=True, run_at_startup=False, timeout=50),
    cron(enqueue_due_scans, minute=EVERY_5_MINUTES, second=0, unique=True, run_at_startup=False, timeout=290),
    # ADR-0003: daily background re-proof of trusted domains (suspends when the proof is gone)
    cron(
        recheck_trusted_domains,
        hour={4},
        minute={10},
        second=0,
        unique=True,
        run_at_startup=False,
        timeout=1800,
    ),
    # ADR-0008 §7: active request log entries are kept 30 days (founder decision 2026-11-25)
    cron(
        purge_active_request_log,
        hour={4},
        minute={40},
        second=0,
        unique=True,
        run_at_startup=False,
        timeout=600,
    ),
    # docs/admin/tenants.md: customer data exports expire after 7 days (file deleted)
    cron(
        purge_customer_exports,
        hour={3},
        minute={25},
        second=0,
        unique=True,
        run_at_startup=False,
        timeout=300,
    ),
    # docs/admin/support-access.md: the end of each support access is audited
    cron(
        record_support_expiries,
        minute=EVERY_5_MINUTES,
        second=30,
        unique=True,
        run_at_startup=False,
        timeout=120,
    ),
]


class WorkerSettings:
    """Read by `arq.worker.create_worker` (see guardhub_api.jobs.__main__)."""

    functions = FUNCTIONS
    cron_jobs = CRON_JOBS
    redis_settings = client.redis_settings()
    job_serializer = staticmethod(client.serialize_job)
    job_deserializer = staticmethod(client.deserialize_job)
    on_startup = startup
    on_shutdown = shutdown
    max_jobs = 4  # shared host (§7.2): alerts and scheduling are light, keep concurrency small
    job_timeout = 300
    keep_result = 3600
    health_check_interval = 60
