"""Billing (Phase 5C) against real PostgreSQL + Redis: today's behaviour by default, plan limits
enforced, one trial per account, a customer can never change their own subscription, and the
provider webhook is refused while charging is off and verified when it is on."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError

from guardhub_api.billing import service
from guardhub_api.config import get_settings
from guardhub_api.db.models import AuditLog, BillingPlan, Module, Scan, Subscription, User
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.scans.service import _within_plan

from .conftest import new_client, signed_in
from .test_active import make_admin

SEED = {
    "free": (25, 1000, 25, 0, True),
    "starter": (25, 1000, 25, 14, False),
    "pro": (25, 1000, 25, 14, False),
}


@pytest.fixture(autouse=True)
async def _restore(redis: Redis) -> AsyncIterator[None]:
    yield
    async with db_session(DbContext.system()) as session:
        for key, (sites, per_day, conc, trial, public) in SEED.items():
            await session.execute(
                update(BillingPlan).where(BillingPlan.key == key).values(
                    max_sites=sites, scans_per_day=per_day, concurrent_scans=conc, trial_days=trial, public=public)
            )  # fmt: skip
        await session.execute(update(Module).values(min_plan="free"))


async def _user_id(email: str) -> uuid.UUID:
    async with db_session(DbContext.system()) as session:
        return (await session.execute(select(User.id).where(User.email == email))).scalar_one()


async def test_defaults_change_nothing_and_charging_is_off(client: httpx.AsyncClient) -> None:
    await signed_in(client)
    body = (await client.get("/api/v1/billing")).json()
    assert body["plan"] == "free" and body["charging_live"] is False
    assert body["limits"]["max_sites"] == 25 and [p["key"] for p in body["plans"]] == ["free"]
    assert body["trial_available"] is False  # no public paid plan yet: the founder decides
    async with new_client("198.51.100.95") as provider:  # no CSRF header, no cookie
        r = await provider.post("/api/v1/billing/webhook/stripe", content=b"{}")
        assert r.status_code == 404  # quiet: never a 5xx, never an error report
        r = await provider.post(
            "/api/v1/billing/webhook/stripe", content=b"{}", headers={"Stripe-Signature": "t=1,v1=00"}
        )
        assert r.status_code == 404


async def test_site_limit_and_one_trial_per_account(client: httpx.AsyncClient) -> None:
    email, _ = await signed_in(client)
    async with db_session(DbContext.system()) as session:
        await session.execute(update(BillingPlan).where(BillingPlan.key == "free").values(max_sites=1))
        await session.execute(update(BillingPlan).where(BillingPlan.key == "starter").values(public=True))
    assert (
        await client.post("/api/v1/projects", json={"name": "A", "target_url": "a-plan.example"})
    ).status_code == 201
    r = await client.post("/api/v1/projects", json={"name": "B", "target_url": "b-plan.example"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "plan_limit_sites"

    r = await client.post("/api/v1/billing/trial", json={"plan": "starter"})
    assert r.status_code == 200, r.text
    assert r.json()["plan"] == "starter" and r.json()["status"] == "trialing"
    assert (
        await client.post("/api/v1/projects", json={"name": "B", "target_url": "b-plan.example"})
    ).status_code == 201
    r = await client.post("/api/v1/billing/trial", json={"plan": "starter"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "trial_used"

    assert await service.end_expired_trials(datetime.now(UTC) + timedelta(days=15)) >= 1
    assert (await client.get("/api/v1/billing")).json()["plan"] == "free"
    async with db_session(DbContext.system()) as session:
        actions = set((await session.execute(select(AuditLog.action).where(AuditLog.target == str(await _user_id(email)))))
                      .scalars().all())  # fmt: skip
    assert {"billing.trial_started", "billing.trial_ended"} <= actions


async def test_manual_scan_limits_and_module_tier(client: httpx.AsyncClient) -> None:
    email, _ = await signed_in(client)
    user_id = await _user_id(email)
    async with db_session(DbContext.system()) as session:
        await session.execute(update(BillingPlan).where(BillingPlan.key == "free").values(scans_per_day=1))
        session.add(Scan(user_id=user_id, target_url="https://x.example", trigger="manual", status="done",
                         public_token_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest()))  # fmt: skip
    async with db_session(DbContext.system()) as session:
        with pytest.raises(Exception, match="daily scan limit"):
            await _within_plan(session, user_id, ["tls_cert"], manual=True)
        # scheduled scans are not counted, only filtered by the module tier
        await session.execute(update(Module).where(Module.key == "tls_cert").values(min_plan="starter"))
        assert await _within_plan(session, user_id, ["tls_cert", "info_leak"], manual=False) == ["info_leak"]


async def test_a_customer_can_never_change_their_own_subscription(client: httpx.AsyncClient) -> None:
    email, _ = await signed_in(client)
    user_id = await _user_id(email)
    with pytest.raises(DBAPIError, match="admin or system context"):
        async with db_session(DbContext(role="user", user_id=user_id)) as session:
            await session.execute(
                text("INSERT INTO subscriptions (user_id, plan, status) VALUES (:u, 'pro', 'active')"),
                {"u": user_id},
            )


async def test_admin_assigns_a_plan_and_edits_limits(client: httpx.AsyncClient) -> None:
    async with new_client("198.51.100.96") as customer:
        email, _ = await signed_in(customer)
    assert await _user_id(email)
    async with new_client("198.51.100.97") as nobody:
        await signed_in(nobody)
        assert (await nobody.get("/api/v1/admin/billing")).status_code == 404
    await make_admin(client)
    r = await client.post(
        "/api/v1/admin/billing/subscriptions", json={"email": email, "plan": "pro", "reason": "invoice 42"}
    )
    assert r.status_code == 200 and r.json()["effective_plan"] == "pro"
    body = {"max_sites": 50, "scans_per_day": 200, "concurrent_scans": 5, "trial_days": 7, "public": True}
    r = await client.put("/api/v1/admin/billing/plans/pro", json=body)
    assert r.status_code == 200 and r.json()["max_sites"] == 50
    assert (
        await client.put("/api/v1/admin/billing/plans/free", json={**body, "public": False})
    ).status_code == 422
    view = (await client.get("/api/v1/admin/billing")).json()
    assert view["charging_live"] is False and view["webhook_secret_configured"] is False


def _signed(secret: str, payload: dict[str, object]) -> tuple[bytes, str]:
    body = json.dumps(payload).encode()
    ts = int(time.time())
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return body, f"t={ts},v1={sig}"


async def test_webhook_verified_applied_once_when_charging_is_on(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    email, _ = await signed_in(client)
    user_id = await _user_id(email)
    s = get_settings()
    monkeypatch.setattr(s, "billing_charging_enabled", True)
    monkeypatch.setattr(s, "billing_provider", "stripe")
    from pydantic import SecretStr

    monkeypatch.setattr(s, "billing_webhook_secret", SecretStr("whsec_test"))
    event = {"id": f"evt_{uuid.uuid4().hex}", "type": "customer.subscription.updated", "data": {"object": {
        "id": "sub_1", "customer": "cus_1", "status": "active",
        "metadata": {"guardhub_user_id": str(user_id), "guardhub_plan": "pro"}}}}  # fmt: skip
    body, sig = _signed("whsec_test", event)
    async with new_client("198.51.100.98") as provider:
        bad = await provider.post(
            "/api/v1/billing/webhook/stripe", content=body, headers={"Stripe-Signature": sig + "0"}
        )
        assert bad.status_code == 404  # a bad signature: quiet 404, nothing applied
        unsigned = await provider.post("/api/v1/billing/webhook/stripe", content=body)
        assert unsigned.status_code == 404
        other = await provider.post(
            "/api/v1/billing/webhook/paddle", content=body, headers={"Stripe-Signature": sig}
        )
        assert other.status_code == 404
        r = await provider.post(
            "/api/v1/billing/webhook/stripe", content=body, headers={"Stripe-Signature": sig}
        )
        assert r.status_code == 200 and r.json() == {"result": "ok"}
        again = await provider.post(
            "/api/v1/billing/webhook/stripe", content=body, headers={"Stripe-Signature": sig}
        )
        assert again.json() == {"result": "duplicate"}
    async with db_session(DbContext.system()) as session:
        sub = (
            await session.execute(select(Subscription).where(Subscription.user_id == user_id))
        ).scalar_one()
    assert (sub.plan, sub.status, sub.provider, sub.provider_customer_id) == (
        "pro",
        "active",
        "stripe",
        "cus_1",
    )


async def test_checkout_is_inert_while_charging_is_off_and_opens_the_provider_page_when_on(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pydantic import SecretStr

    from guardhub_api.billing import service as billing_service

    await signed_in(client)
    r = await client.post("/api/v1/billing/checkout", json={"plan": "pro"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "billing_not_live"
    assert (await client.get("/api/v1/billing")).json()["checkout_plans"] == []

    s = get_settings()
    for key, value in (
        ("billing_charging_enabled", True),
        ("billing_provider", "stripe"),
        ("billing_webhook_secret", SecretStr("whsec_test")),
        ("billing_api_key", SecretStr("sk_test_only")),
        ("billing_price_ids", "pro=price_test_pro"),
    ):
        monkeypatch.setattr(s, key, value)
    sent: list[tuple[str, str]] = []

    async def fake_session(price: str, user: object, plan: str) -> str:
        sent.append((price, plan))
        return "https://checkout.stripe.com/c/pay/cs_test_1"

    monkeypatch.setattr(billing_service, "_stripe_session", fake_session)
    async with db_session(DbContext.system()) as session:
        await session.execute(update(BillingPlan).where(BillingPlan.key == "pro").values(public=True))
    try:
        assert (await client.get("/api/v1/billing")).json()["checkout_plans"] == ["pro"]
        r = await client.post("/api/v1/billing/checkout", json={"plan": "starter"})
        assert r.status_code == 422 and r.json()["error"]["code"] == "plan_not_available"  # no price
        r = await client.post("/api/v1/billing/checkout", json={"plan": "free"})
        assert r.status_code == 422  # not an upgrade
        r = await client.post("/api/v1/billing/checkout", json={"plan": "pro"})
        assert r.status_code == 200 and r.json() == {"url": "https://checkout.stripe.com/c/pay/cs_test_1"}
        assert sent == [("price_test_pro", "pro")]
    finally:
        async with db_session(DbContext.system()) as session:
            await session.execute(update(BillingPlan).where(BillingPlan.key == "pro").values(public=False))


async def test_public_price_list_needs_no_session_and_says_nothing_can_be_bought_while_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pydantic import SecretStr

    from guardhub_api.findings.contract_gen import ACTIVE_CHECK_IDS

    async with db_session(DbContext.system()) as session:
        was_on = (
            await session.execute(select(Module.enabled_global).where(Module.key == "open_admin"))
        ).scalar_one()
        await session.execute(
            update(Module).where(Module.key == "security_headers").values(min_plan="starter")
        )
        await session.execute(update(Module).where(Module.key == "open_admin").values(enabled_global=False))
        on = {
            str(k)
            for (k,) in (
                await session.execute(
                    select(Module.key).where(Module.enabled_global.is_(True), Module.maintenance.is_(False))
                )
            ).all()
        }
    try:
        async with new_client("198.51.100.96") as anon:  # no cookie: a visitor of the landing page
            body = (await anon.get("/api/v1/public/plans")).json()
        assert body["currency"] == "TRY" and body["charging_live"] is False and body["purchasable"] == []
        assert set(body["enabled_checks"]) == on and "open_admin" not in body["enabled_checks"]
        plans = {p["key"]: p for p in body["plans"]}
        assert list(plans) == ["free", "starter", "pro"]  # never internal_full
        assert plans["free"]["price"] is None
        assert (plans["starter"]["price"], plans["pro"]["price"]) == ("499.00", "1499.00")
        active_on = len(on & set(ACTIVE_CHECK_IDS))
        assert plans["free"]["active_modules"] == 0 and plans["starter"]["active_modules"] == 0
        assert plans["free"]["modules"] == len(on) - active_on - 1  # security_headers needs starter
        assert plans["starter"]["modules"] == len(on) - active_on
        assert plans["pro"]["modules"] == len(on) and plans["pro"]["active_modules"] == active_on
        assert "user_id" not in json.dumps(body) and "@" not in json.dumps(body)

        s = get_settings()
        for key, value in (
            ("billing_charging_enabled", True),
            ("billing_provider", "stripe"),
            ("billing_webhook_secret", SecretStr("whsec_test")),
            ("billing_api_key", SecretStr("sk_test_only")),
            ("billing_price_ids", "starter=price_test_s,pro=price_test_pro"),
        ):
            monkeypatch.setattr(s, key, value)
        async with db_session(DbContext.system()) as session:
            await session.execute(update(BillingPlan).where(BillingPlan.key == "pro").values(public=True))
        async with new_client("198.51.100.96") as anon:
            body = (await anon.get("/api/v1/public/plans")).json()
        # starter has a price but is not public: the checkout would refuse it, so it is not buyable
        assert body["charging_live"] is True and body["purchasable"] == ["pro"]
    finally:
        async with db_session(DbContext.system()) as session:
            await session.execute(update(BillingPlan).where(BillingPlan.key == "pro").values(public=False))
            await session.execute(
                update(Module).where(Module.key == "open_admin").values(enabled_global=was_on)
            )
