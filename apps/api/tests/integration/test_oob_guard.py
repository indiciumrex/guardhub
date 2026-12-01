"""CD gate E-oob's operator CLI against real PostgreSQL + Redis: active_ssrf goes off (audited),
the oob_unreachable alarm opens once and is mailed once by api-jobs, a re-run is idempotent, and
nothing ever switches the module back on."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime

import pytest
from redis.asyncio import Redis
from sqlalchemy import select, update

from guardhub_api.db.models import AuditLog, Module, OpsAlert
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.ops import oob_guard
from guardhub_api.opsalerts import service


async def _ssrf_on() -> bool:
    async with db_session(DbContext.system()) as session:
        stmt = select(Module.enabled_global).where(Module.key == "active_ssrf")
        return bool((await session.execute(stmt)).scalar_one())


async def _set_ssrf(on: bool) -> None:  # directly: the founder's gate keeps the API from doing this
    async with db_session(DbContext.system()) as session:
        await session.execute(update(Module).where(Module.key == "active_ssrf").values(enabled_global=on))


async def _resolve_oob_alerts() -> None:
    async with db_session(DbContext.system()) as session:
        await session.execute(
            update(OpsAlert)
            .where(OpsAlert.kind == "oob_unreachable", OpsAlert.status != "resolved")
            .values(status="resolved", resolved_at=datetime.now(UTC))
        )


@pytest.fixture(autouse=True)
async def clean() -> AsyncIterator[None]:
    await _resolve_oob_alerts()
    yield
    await _resolve_oob_alerts()
    await _set_ssrf(False)


async def _open_alerts() -> list[OpsAlert]:
    async with db_session(DbContext.system()) as session:
        stmt = select(OpsAlert).where(OpsAlert.kind == "oob_unreachable", OpsAlert.status != "resolved")
        return list((await session.execute(stmt)).scalars().all())


async def _audit(action: str, since: int) -> list[AuditLog]:
    async with db_session(DbContext.system()) as session:
        stmt = select(AuditLog).where(AuditLog.action == action, AuditLog.id > since).order_by(AuditLog.id)
        return list((await session.execute(stmt)).scalars().all())


async def _last_audit_id() -> int:
    async with db_session(DbContext.system()) as session:
        rows = await session.execute(select(AuditLog.id).order_by(AuditLog.id.desc()).limit(1))
        return int(rows.scalar_one_or_none() or 0)


async def test_switches_ssrf_off_audits_and_raises_the_alarm_once(redis: Redis) -> None:
    await _set_ssrf(True)
    since = await _last_audit_id()

    assert await oob_guard.disable_ssrf("CD gate E-oob: probe answered 000:0:\nx") == "switched_off"
    assert not await _ssrf_on()
    [toggle] = await _audit("module.toggle", since)
    assert toggle.actor == "system:cd-oob-guard"
    assert toggle.target == "active_ssrf"
    assert toggle.metadata_ == {"from": "true", "to": "false"}
    [event] = await _audit("ops.oob_unreachable", since)
    assert event.metadata_["ssrf"] == "switched_off"
    assert event.metadata_["reason"] == "CD gate E-oob: probe answered 000:0: x"
    [alert] = await _open_alerts()
    assert alert.status == "open"
    assert alert.emailed_at is None  # mailed by api-jobs (egress), not by the CLI
    assert [a.target for a in await _audit("ops_alert.opened", since)] == [str(alert.id)]

    # idempotent: already off, nothing toggled, the same alert refreshed (no second one)
    assert await oob_guard.disable_ssrf("CD gate E-oob: again") == "already_off"
    assert not await _ssrf_on()
    assert len(await _audit("module.toggle", since)) == 1
    assert len(await _audit("ops_alert.opened", since)) == 1
    [again] = await _open_alerts()
    assert again.id == alert.id
    assert again.value == 2

    # api-jobs mails it once (SMTP is not configured in tests: one recorded attempt, no retry loop)
    await service.evaluate(redis)
    [mailed] = await _open_alerts()
    assert mailed.emailed_at is not None
    emailed = mailed.emailed_at
    await service.evaluate(redis)
    [still] = await _open_alerts()
    assert still.emailed_at == emailed
    assert still.status == "open"  # an event alert never resolves on its own
    assert not await _ssrf_on()  # and nothing switches SSRF back on


async def test_after_an_admin_resolved_it_a_new_failure_opens_a_new_alert() -> None:
    assert await oob_guard.disable_ssrf("first") == "already_off"
    [first] = await _open_alerts()
    await _resolve_oob_alerts()
    await oob_guard.disable_ssrf("second")
    [second] = await _open_alerts()
    assert second.id != first.id
