"""Cost & resource visibility against real PostgreSQL + Redis (docs/admin/cost.md).

Rules under test: admin-only (404 for customers), `cost.view` to read (403 otherwise), unit
prices only with `config.manage`, validated and audited; no prices -> no money figures; customer
e-mail addresses are masked; passive scans report requests as not recorded (null), never zero."""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import text, update

from guardhub_api.db.models import User
from guardhub_api.db.session import DbContext, db_session

from .admin_helpers import admin_secret
from .conftest import FakeScanner, new_client, signed_in
from .test_admin_center import customer_scan, make_admin

ADMIN = "/api/v1/admin"


@pytest.fixture(autouse=True)
async def _fresh_state(redis: Redis) -> AsyncIterator[None]:
    """`redis` flushes the rate limits (sign-up is 5/IP/hour across the suite); the unit prices are
    global, so every test leaves none behind."""
    yield
    async with db_session(DbContext.system()) as session:
        await session.execute(text("DELETE FROM platform_settings WHERE key = 'cost.unit_prices'"))


async def _set_admin_role(email: str, role: str | None) -> None:
    user_id, _ = await admin_secret(email)
    async with db_session(DbContext.system()) as session:
        await session.execute(update(User).where(User.id == user_id).values(admin_role=role))


async def test_cost_routes_are_admin_only(client: httpx.AsyncClient) -> None:
    await signed_in(client)
    for method, path, body in (
        ("GET", "/cost", None),
        ("PUT", "/cost/prices", {"per_scan_minute": "0.01"}),
    ):
        r = await client.request(method, ADMIN + path, json=body)
        assert r.status_code == 404, (method, path, r.status_code)


async def test_cost_permissions(client: httpx.AsyncClient) -> None:
    email = await make_admin(client)
    await _set_admin_role(email, "analyst")  # no cost.view
    r = await client.get(f"{ADMIN}/cost")
    assert r.status_code == 403 and r.json()["error"]["code"] == "permission_denied"
    await _set_admin_role(email, "finance")  # cost.view, but not config.manage
    assert (await client.get(f"{ADMIN}/cost")).status_code == 200
    r = await client.put(f"{ADMIN}/cost/prices", json={"per_scan_minute": "0.01"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "permission_denied"
    await _set_admin_role(email, "system_admin")  # both
    assert (await client.put(f"{ADMIN}/cost/prices", json={"per_scan_minute": "0.01"})).status_code == 200


async def test_usage_prices_and_masking(redis: Redis, scanner: FakeScanner) -> None:
    async with new_client("198.51.100.41") as owner, new_client("198.51.100.42") as client:
        scan_id = await customer_scan(owner, redis, scanner)
        me = (await owner.get("/api/v1/auth/me")).json()
        owner_email, owner_id = me["email"], me["id"]
        await make_admin(client)

        assert (await client.get(f"{ADMIN}/cost", params={"days": 14})).status_code == 422

        r = await client.get(f"{ADMIN}/cost", params={"days": 7})
        assert r.status_code == 200, r.text
        view = r.json()
        assert view["days"] == 7 and view["per_check_timing_recorded"] is False
        assert view["request_log_retention_days"] == 30
        assert view["prices"]["any_set"] is False
        assert view["totals"]["estimate"] is None  # no unit prices -> no money
        assert view["totals"]["scans"] >= 1 and view["totals"]["completed"] >= 1

        tenant = next(t for t in view["tenants"] if t["user_id"] == owner_id)
        assert owner_email not in r.text  # masked like the reports
        assert tenant["kind"] == "customer" and "***@" in tenant["label"]
        assert tenant["usage"]["scans"] == 1 and tenant["usage"]["completed"] == 1
        assert tenant["usage"]["findings"] >= 2
        assert tenant["usage"]["requests_sent"] is None  # passive scan: not recorded
        assert tenant["usage"]["estimate"] is None

        mods = {m["check_id"]: m for m in view["modules"]}
        assert mods["exposed_files"]["runs"] >= 1 and mods["exposed_files"]["findings"] >= 1
        assert mods["exposed_files"]["requests_sent"] is None and mods["exposed_files"]["active"] is False
        assert len(view["top_scans"]) <= 10
        durations = [s["duration_seconds"] for s in view["top_scans"]]
        assert durations == sorted(durations, reverse=True)
        for top in view["top_scans"]:
            assert top["target"].count("***") == 1 and owner_email not in top["tenant_label"]
            if top["scan_id"] == scan_id:
                assert top["outcome"] == "completed" and top["user_id"] == owner_id

        # invalid prices are refused
        for bad in ({"per_scan_minute": "-1"}, {"per_scan_minute": "abc"}, {"currency": "euro"}):
            assert (await client.put(f"{ADMIN}/cost/prices", json=bad)).status_code == 422, bad

        # set prices -> an estimate appears; audited with before and after
        r = await client.put(
            f"{ADMIN}/cost/prices",
            json={"currency": "EUR", "per_scan_minute": "0.02", "per_1k_requests": "0.5", "reason": "Q4"},
        )
        assert r.status_code == 200, r.text
        assert r.json()["any_set"] is True and r.json()["per_scan_minute"] == "0.02"
        view = (await client.get(f"{ADMIN}/cost", params={"days": 7})).json()
        est = view["totals"]["estimate"]
        assert est["currency"] == "EUR" and est["scan_time"] is not None
        assert est["requests"] is None or view["totals"]["requests_sent"] is not None
        trail = (await client.get(f"{ADMIN}/audit", params={"action": "cost.prices_changed"})).json()
        assert trail[0]["changes"]["per_scan_minute_to"] == "0.02"
        assert trail[0]["changes"]["per_scan_minute_from"] == ""

        # clearing every price removes them again
        r = await client.put(f"{ADMIN}/cost/prices", json={"per_scan_minute": None, "per_1k_requests": None})
        assert r.status_code == 200 and r.json()["any_set"] is False
        view = (await client.get(f"{ADMIN}/cost", params={"days": 7})).json()
        assert view["totals"]["estimate"] is None
