"""iyzico subscriptions against real PostgreSQL + Redis, with iyzico replaced by a mock transport:
state only from a server-to-server re-fetch; the webhook is a trigger that always answers 200;
unknown references cost nothing; each notification is processed once; the optional signature is
enforced when present; the callback re-fetches; reconcile catches up; tenants are isolated."""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from redis.asyncio import Redis
from sqlalchemy import select, update
from sqlalchemy.exc import DBAPIError

from guardhub_api.billing import iyzico_subscriptions as subs
from guardhub_api.billing.iyzico import IyzicoClient, subscription_webhook_signature
from guardhub_api.config import get_settings
from guardhub_api.db.models import BillingEvent, IyzicoCatalog, IyzicoSubscription, User
from guardhub_api.db.session import DbContext, db_session

from .conftest import new_client, signed_in
from .test_active import make_admin

SECRET = "sandbox-test-secret"


class FakeIyzico:
    """Answers like the sandbox; records every call (method, path)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.subscription_status: dict[str, str] = {}
        self.checkout: dict[str, dict[str, Any]] = {}
        self.counter = 0
        self.products: list[dict[str, Any]] = []  # what iyzico holds, as its product list shows it

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append((request.method, path))
        assert request.headers["authorization"].startswith("IYZWSv2 ")
        if path == "/v2/subscription/products" and request.method == "GET":
            return self._ok({"totalCount": len(self.products), "items": self.products})
        if path == "/v2/subscription/products":  # creates answer 201 Created, like the sandbox
            body = json.loads(request.content)
            product = {"referenceCode": self._ref("prod"), "name": body["name"], "status": "ACTIVE",
                       "pricingPlans": []}  # fmt: skip
            self.products.append(product)
            return self._ok(product, 201)
        if path.endswith("/pricing-plans"):
            body = json.loads(request.content)
            plan = {"referenceCode": self._ref("plan"), "name": body["name"], "status": "ACTIVE",
                    "price": float(body["price"]), "currencyCode": body["currencyCode"],
                    "paymentInterval": body["paymentInterval"]}  # fmt: skip
            next(p for p in self.products if p["referenceCode"] in path)["pricingPlans"].append(plan)
            return self._ok(plan, 201)
        if path == "/v2/subscription/checkoutform/initialize":
            token = self._ref("tok")
            return httpx.Response(
                200, json={"status": "success", "token": token, "checkoutFormContent": "<script></script>",
                           "tokenExpireTime": 1800},
            )  # fmt: skip
        if path.startswith("/v2/subscription/checkoutform/"):
            res = self.checkout.get(path.rsplit("/", 1)[1])
            if res is None:
                return httpx.Response(200, json={"status": "failure", "errorCode": "100001"})
            return self._ok(res)
        if path.startswith("/v2/subscription/subscriptions/"):
            ref = path.rsplit("/", 1)[1]
            status = self.subscription_status.get(ref)
            if status is None:
                return httpx.Response(404, json={"status": "failure", "errorCode": "201400"})
            return self._ok({"referenceCode": ref, "subscriptionStatus": status})
        return httpx.Response(404, json={"status": "failure"})

    def _ref(self, prefix: str) -> str:
        self.counter += 1
        return f"{prefix}-{uuid.uuid4()}"

    @staticmethod
    def _ok(data: dict[str, Any], status: int = 200) -> httpx.Response:
        return httpx.Response(status, json={"status": "success", "data": data})

    def refetches(self) -> int:
        return sum(1 for m, p in self.calls if m == "GET" and p != "/v2/subscription/products")


@pytest.fixture
async def iyz(monkeypatch: pytest.MonkeyPatch, redis: Redis) -> AsyncIterator[FakeIyzico]:
    fake = FakeIyzico()

    def client() -> IyzicoClient:
        return IyzicoClient(
            SecretStr("sandbox-test-key"),
            SecretStr(SECRET),
            "https://sandbox-api.iyzipay.com",
            transport=httpx.MockTransport(fake.handler),
        )

    monkeypatch.setattr(IyzicoClient, "from_settings", staticmethod(client))
    monkeypatch.setattr(get_settings(), "iyzico_secret_key", SecretStr(SECRET))
    await redis.flushdb()
    yield fake
    await redis.flushdb()


async def _user(email: str | None = None) -> uuid.UUID:
    async with db_session(DbContext.system()) as session:
        user = User(email=email or f"iyz-{uuid.uuid4().hex[:8]}@example.com", password_hash="x")
        session.add(user)
        await session.flush()
        return user.id


async def _row(user_id: uuid.UUID, **values: Any) -> uuid.UUID:
    row = IyzicoSubscription(
        user_id=user_id,
        environment="sandbox",
        plan_key="starter",
        pricing_plan_reference_code=f"plan-{uuid.uuid4()}",
        **values,
    )
    async with db_session(DbContext.system()) as session:
        session.add(row)
        await session.flush()
        return row.id


async def _get(row_id: uuid.UUID) -> IyzicoSubscription:
    async with db_session(DbContext.system()) as session:
        row = await session.get(IyzicoSubscription, row_id)
        assert row is not None
        session.expunge(row)
        return row


def _event(
    sub_ref: str, kind: str = "subscription.order.success", order: str | None = None
) -> dict[str, Any]:
    return {
        "orderReferenceCode": order or str(uuid.uuid4()),
        "customerReferenceCode": str(uuid.uuid4()),
        "subscriptionReferenceCode": sub_ref,
        "iyziReferenceCode": str(uuid.uuid4()),
        "iyziEventType": kind,
        "iyziEventTime": 1758704403161,
    }


def _no_csrf(c: httpx.AsyncClient) -> httpx.AsyncClient:
    c.headers.pop("X-GuardHub-CSRF", None)  # like iyzico / a cross-site form: no cookie, no header
    return c


async def _iyzico_events() -> int:
    async with db_session(DbContext.system()) as session:
        return len(
            (await session.execute(select(BillingEvent).where(BillingEvent.provider == "iyzico"))).all()
        )


async def _post_webhook(body: bytes, headers: dict[str, str] | None = None) -> httpx.Response:
    async with _no_csrf(new_client("198.51.100.120")) as provider:
        return await provider.post("/api/v1/billing/webhook/iyzico", content=body, headers=headers or {})


async def test_webhook_is_a_trigger_state_comes_from_the_refetch(iyz: FakeIyzico) -> None:
    ref = str(uuid.uuid4())
    row_id = await _row(
        await _user(), subscription_reference_code=ref, iyzico_status="ACTIVE", billing_status="active"
    )
    iyz.subscription_status[ref] = "UNPAID"
    # the body claims success; iyzico (the re-fetch) says UNPAID: the re-fetch wins
    r = await _post_webhook(json.dumps(_event(ref)).encode())
    assert r.status_code == 200 and r.json() == {"result": "ok"}
    row = await _get(row_id)
    assert (row.iyzico_status, row.billing_status) == ("UNPAID", "past_due")
    assert iyz.calls == [("GET", f"/v2/subscription/subscriptions/{ref}")]


async def test_unknown_or_garbage_costs_nothing_and_answers_the_same(iyz: FakeIyzico) -> None:
    before = await _iyzico_events()
    for body in (
        b"not json",
        b"{}",
        json.dumps(_event(str(uuid.uuid4()))).encode(),  # a well-formed ref that is not ours
        json.dumps({**_event(str(uuid.uuid4())), "iyziEventType": "something.else"}).encode(),
        json.dumps(_event("../../etc")).encode(),
        b"x" * 10000,
    ):
        r = await _post_webhook(body)
        assert r.status_code == 200 and r.json() == {"result": "ok"}
    assert iyz.calls == []  # no re-fetch for anything that is not ours
    assert await _iyzico_events() == before  # and nothing stored


async def test_an_ignored_notification_logs_why_and_its_shape_never_its_values(
    iyz: FakeIyzico, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    caplog.set_level(logging.INFO, logger="guardhub_api.billing.iyzico_subscriptions")
    unknown = str(uuid.uuid4())
    cases = [
        (b"not json", "not_json"),
        (b"[1]", "not_object"),
        (
            json.dumps({**_event(unknown), "iyziEventType": "SUBSCRIPTION_ORDER_SUCCESS"}).encode(),
            "event_type",
        ),
        (json.dumps({**_event(unknown), "orderReferenceCode": 12}).encode(), "refs"),
        (json.dumps(_event(unknown)).encode(), "unknown_subscription"),
        (b"x" * 5000, "too_large"),
    ]
    for body, _ in cases:
        await _post_webhook(body)
    records = [r for r in caplog.records if r.msg == "iyzico_webhook_ignored"]
    assert [getattr(r, "reason", None) for r in records] == [reason for _, reason in cases]
    by_reason = {r.reason: r for r in records}  # type: ignore[attr-defined]
    assert by_reason["event_type"].event_type == "SUBSCRIPTION_ORDER_SUCCESS"  # type: ignore[attr-defined]
    assert by_reason["refs"].bad_refs == ["orderReferenceCode"]  # type: ignore[attr-defined]
    assert "subscriptionReferenceCode" in by_reason["unknown_subscription"].fields  # type: ignore[attr-defined]
    assert unknown not in caplog.text  # a reference code is never logged
    assert iyz.calls == []


async def test_each_notification_once_and_refetch_rate_limited(iyz: FakeIyzico) -> None:
    ref = str(uuid.uuid4())
    row_id = await _row(await _user(), subscription_reference_code=ref)
    iyz.subscription_status[ref] = "ACTIVE"
    event = _event(ref)
    for _ in range(3):  # the same notification three times (iyzico retries)
        assert (await _post_webhook(json.dumps(event).encode())).status_code == 200
    assert iyz.refetches() == 1
    # a different notification within the cooldown: no second fetch now, the reconcile tick does it
    assert (
        await _post_webhook(json.dumps(_event(ref, "subscription.order.failure")).encode())
    ).status_code == 200
    assert iyz.refetches() == 1
    assert (await _get(row_id)).sync_requested_at is not None
    assert await subs.reconcile_once(IyzicoClient.from_settings()) >= 1
    row = await _get(row_id)
    assert row.sync_requested_at is None and row.billing_status == "active"


async def test_signature_when_present_must_verify(iyz: FakeIyzico, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "iyzico_merchant_id", "3440030")
    ref = str(uuid.uuid4())
    row_id = await _row(await _user(), subscription_reference_code=ref)
    iyz.subscription_status[ref] = "ACTIVE"
    event = _event(ref)
    bad = await _post_webhook(json.dumps(event).encode(), {"X-IYZ-SIGNATURE-V3": "00" * 32})
    assert bad.status_code == 200 and iyz.calls == [] and (await _get(row_id)).billing_status == "checkout"
    sig = subscription_webhook_signature(
        "3440030",
        SECRET,
        event["iyziEventType"],
        ref,
        event["orderReferenceCode"],
        event["customerReferenceCode"],
    )
    good = await _post_webhook(json.dumps(event).encode(), {"X-IYZ-SIGNATURE-V3": sig})
    assert good.status_code == 200 and (await _get(row_id)).billing_status == "active"


async def test_admin_sees_the_last_notification_and_the_url_to_paste(
    iyz: FakeIyzico, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The founder checks iyzico's panel slot by the last notification: when, its type and what
    GuardHub did. Never a reference code. Garbage is recorded too (the slot is right, the body
    is not ours)."""
    monkeypatch.setattr(get_settings(), "iyzico_merchant_id", "3440030")
    ref = str(uuid.uuid4())
    await _row(await _user(), subscription_reference_code=ref)
    iyz.subscription_status[ref] = "ACTIVE"
    event = _event(ref)
    sig = subscription_webhook_signature(
        "3440030",
        SECRET,
        event["iyziEventType"],
        ref,
        event["orderReferenceCode"],
        event["customerReferenceCode"],
    )
    await _post_webhook(json.dumps(event).encode(), {"X-IYZ-SIGNATURE-V3": sig})
    async with new_client("198.51.100.124") as admin:
        await make_admin(admin)
        view = (await admin.get("/api/v1/admin/billing/iyzico")).json()
        seen = view["last_webhook"]
        assert (seen["event_type"], seen["outcome"]) == (event["iyziEventType"], "synced_signed")
        assert view["webhook_url"].endswith("/api/v1/billing/webhook/iyzico")
        assert ref not in json.dumps(view["last_webhook"])
        await _post_webhook(json.dumps(event).encode(), {"X-IYZ-SIGNATURE-V3": sig})
        seen = (await admin.get("/api/v1/admin/billing/iyzico")).json()["last_webhook"]
        assert seen["outcome"] == "duplicate"  # iyzico's retry: once only
        await _post_webhook(b"not json")
        seen = (await admin.get("/api/v1/admin/billing/iyzico")).json()["last_webhook"]
        assert (seen["event_type"], seen["outcome"]) == (None, "ignored:not_json")


async def test_callback_refetches_and_never_trusts_the_post(iyz: FakeIyzico) -> None:
    async with _no_csrf(new_client("198.51.100.121")) as browser:  # a cross-site form POST
        r = await browser.post(
            "/api/v1/billing/iyzico/callback", content=b"token=unknown-token-123&status=success",
            headers={"content-type": "application/x-www-form-urlencoded"},
        )  # fmt: skip
        assert r.status_code == 303 and r.headers["location"].endswith("/account/plan?checkout=cancelled")
        assert iyz.calls == []  # not a token GuardHub issued: no call

        token, ref = f"tok-{uuid.uuid4()}", str(uuid.uuid4())
        row_id = await _row(await _user(), checkout_token=token, test=True)
        iyz.checkout[token] = {"referenceCode": ref, "subscriptionStatus": "ACTIVE",
                               "customerReferenceCode": str(uuid.uuid4())}  # fmt: skip
        iyz.subscription_status[ref] = "ACTIVE"
        r = await browser.post(
            "/api/v1/billing/iyzico/callback", content=f"token={token}".encode(),
            headers={"content-type": "application/x-www-form-urlencoded"},
        )  # fmt: skip
        assert r.status_code == 303 and r.headers["location"].endswith("/admin/billing?iyzico=active")
    row = await _get(row_id)
    assert (row.subscription_reference_code, row.iyzico_status, row.billing_status) == (
        ref,
        "ACTIVE",
        "active",
    )

    # a failed form: the callback marks it failed (from iyzico's answer, not the POST)
    token2 = f"tok-{uuid.uuid4()}"
    row2 = await _row(await _user(), checkout_token=token2, test=True)
    async with _no_csrf(new_client("198.51.100.122")) as browser:
        r = await browser.post(
            "/api/v1/billing/iyzico/callback", content=f"token={token2}&status=success".encode(),
            headers={"content-type": "application/x-www-form-urlencoded"},
        )  # fmt: skip
    assert r.headers["location"].endswith("/admin/billing?iyzico=failed")
    failed = await _get(row2)
    assert (failed.iyzico_status, failed.billing_status, failed.last_error_code) == (
        "FAILED",
        "failed",
        "100001",
    )


async def test_reconcile_leaves_an_open_form_alone_and_closes_a_stale_one(iyz: FakeIyzico) -> None:
    fresh = await _row(await _user(), checkout_token=f"tok-{uuid.uuid4()}")
    stale = await _row(await _user(), checkout_token=f"tok-{uuid.uuid4()}")
    async with db_session(DbContext.system()) as session:
        await session.execute(
            update(IyzicoSubscription)
            .where(IyzicoSubscription.id == stale)
            .values(created_at=datetime.now(UTC) - timedelta(hours=1))
        )
    await subs.reconcile_once(IyzicoClient.from_settings())
    assert (await _get(fresh)).billing_status == "checkout"
    assert (await _get(stale)).billing_status == "failed"


async def test_tenant_isolation(client: httpx.AsyncClient, iyz: FakeIyzico) -> None:
    mine, other = await _user(), await _user()
    mine_row, other_row = await _row(mine), await _row(other)
    async with db_session(DbContext(role="user", user_id=mine)) as session:
        visible = (await session.execute(select(IyzicoSubscription.id))).scalars().all()
        assert mine_row in visible and other_row not in visible
        assert (await session.execute(select(IyzicoCatalog))).scalars().all() == []
    with pytest.raises(DBAPIError):  # a tenant can never write its own billing state
        async with db_session(DbContext(role="user", user_id=mine)) as session:
            await session.execute(
                update(IyzicoSubscription)
                .where(IyzicoSubscription.id == mine_row)
                .values(billing_status="active")
            )


async def test_catalog_is_created_once_and_admin_sees_it(client: httpx.AsyncClient, iyz: FakeIyzico) -> None:
    first = await subs.ensure_catalog(IyzicoClient.from_settings())
    again = await subs.ensure_catalog(IyzicoClient.from_settings())
    assert {(r.kind, r.key) for r in first} == {("product", "guardhub"), ("plan", "starter"), ("plan", "pro")}
    assert [r.reference_code for r in first] == [r.reference_code for r in again]
    assert sum(1 for m, _ in iyz.calls if m == "POST") == 3  # product + two plans, only once
    plans = {r.key: r for r in first if r.kind == "plan"}
    assert (str(plans["starter"].price), str(plans["pro"].price)) == ("499.00", "1499.00")

    await signed_in(client)
    assert (await client.get("/api/v1/admin/billing/iyzico")).status_code == 404  # admin routes hide
    async with new_client("198.51.100.123") as admin:
        await make_admin(admin)
        view = (await admin.get("/api/v1/admin/billing/iyzico")).json()
    assert {c["key"] for c in view["catalog"]} == {"guardhub", "starter", "pro"}


async def test_catalog_adopts_what_iyzico_already_holds(iyz: FakeIyzico) -> None:
    """A product (and a plan) created in iyzico by an earlier run that did not store the reference
    codes is adopted by name and price, never created twice."""
    # the app role cannot delete catalogue rows, so this runs in the (still empty) live scope;
    # the mock transport answers, nothing leaves the test
    live = IyzicoClient(
        SecretStr("test-key"),
        SecretStr(SECRET),
        "https://api.iyzipay.com",
        transport=httpx.MockTransport(iyz.handler),
    )
    assert not live.is_sandbox
    product = {"referenceCode": f"prod-{uuid.uuid4()}", "name": subs.PRODUCT_NAME, "status": "ACTIVE",
               "pricingPlans": [{"referenceCode": f"plan-{uuid.uuid4()}", "name": "Başlangıç",
                                 "status": "ACTIVE", "price": 499.0, "currencyCode": "TRY",
                                 "paymentInterval": "MONTHLY"}]}  # fmt: skip
    iyz.products.append(product)
    rows = {(r.kind, r.key): r for r in await subs.ensure_catalog(live)}
    assert rows[("product", "guardhub")].reference_code == product["referenceCode"]
    assert rows[("plan", "starter")].reference_code == product["pricingPlans"][0]["referenceCode"]
    posts = [p for m, p in iyz.calls if m == "POST"]
    assert posts == [f"/v2/subscription/products/{product['referenceCode']}/pricing-plans"]  # pro only
