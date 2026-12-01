"""Anomaly detection status against real PostgreSQL + Redis (docs/admin/anomaly.md).

Rules under test: admin-only (404), `audit.read` (403 otherwise); off by default with the
data-sufficiency numbers; switching the setting on without enough real traffic gives
"insufficient_data" and runs nothing."""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import text, update

from guardhub_api.anomaly import service as anomaly
from guardhub_api.db.models import User
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.platform import service as platform

from .admin_helpers import admin_secret
from .conftest import signed_in
from .test_admin_center import make_admin

ADMIN = "/api/v1/admin"


@pytest.fixture(autouse=True)
async def _fresh_state(redis: Redis) -> AsyncIterator[None]:
    """`redis` flushes the rate limits; the setting is global, so every test leaves it off."""
    yield
    async with db_session(DbContext.system()) as session:
        await session.execute(text("DELETE FROM platform_settings WHERE key = 'flags.anomaly_detection'"))
    platform.clear_cache()


async def test_anomaly_status_is_admin_only(client: httpx.AsyncClient) -> None:
    await signed_in(client)
    assert (await client.get(f"{ADMIN}/anomaly/status")).status_code == 404


async def test_anomaly_status_needs_audit_read(client: httpx.AsyncClient) -> None:
    email = await make_admin(client)
    user_id, _ = await admin_secret(email)
    async with db_session(DbContext.system()) as session:
        await session.execute(update(User).where(User.id == user_id).values(admin_role="finance"))
    r = await client.get(f"{ADMIN}/anomaly/status")
    assert r.status_code == 403 and r.json()["error"]["code"] == "permission_denied"


async def test_off_until_real_traffic(client: httpx.AsyncClient) -> None:
    await make_admin(client)
    r = await client.get(f"{ADMIN}/anomaly/status")
    assert r.status_code == 200, r.text
    s = r.json()
    assert s["state"] == "off" and s["setting_enabled"] is False
    assert s["requirements"] == {
        "min_history_days": anomaly.MIN_HISTORY_DAYS,
        "min_scans_30d": anomaly.MIN_SCANS_30D,
    }
    assert s["signals"] == [] and s["evaluated_at"] is None
    assert [d["name"] for d in s["detectors"]] == ["scan_failure_spike"]
    assert all(d["running"] is False for d in s["detectors"])

    # switched on, but a test database has no 30 days of real traffic: nothing runs
    r = await client.put(f"{ADMIN}/config/settings/flags.anomaly_detection", json={"value": True})
    assert r.status_code == 200, r.text
    s = (await client.get(f"{ADMIN}/anomaly/status")).json()
    assert s["setting_enabled"] is True
    if not s["data"]["sufficient"]:
        assert s["state"] == "insufficient_data"
        assert s["signals"] == [] and all(d["running"] is False for d in s["detectors"])
