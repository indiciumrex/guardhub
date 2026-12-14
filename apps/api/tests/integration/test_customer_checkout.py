"""The customer's iyzico checkout against real PostgreSQL + Redis, iyzico replaced by a mock:

- closed by default (charging off, no KVKK notice): 409, nothing offered;
- the KVKK notice must be published and accepted exactly (version + SHA-256);
- buyer details are validated, sealed per tenant (RLS) and sent only to iyzico, never audited;
- the sandbox rehearsal (listed users only) makes test rows that never change a plan;
- live: an ACTIVE subscription, re-fetched from iyzico after the callback, sets the plan;
- a failed payment is recorded as failed and sends the buyer back with "cancelled".
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from redis.asyncio import Redis
from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert

from guardhub_api.billing.iyzico import IyzicoClient
from guardhub_api.config import get_settings
from guardhub_api.db.models import (
    AuditLog,
    BillingPlan,
    BillingProfile,
    IyzicoCatalog,
    IyzicoSubscription,
    KvkkConsent,
    Subscription,
    User,
)
from guardhub_api.db.session import DbContext, db_session

from .conftest import new_client, signed_in
from .test_iyzico_subscriptions import FakeIyzico

KVKK_EN = b"KVKK notice and consent (test only, not the real text)\n"
KVKK_TR = b"KVKK aydinlatma metni (yalnizca test)\n"
VERSION = "2026-12-14"
TCKN = "10000000146"
BUYER = {
    "first_name": "Test",
    "last_name": "Buyer",
    "identity_number": TCKN,
    "phone": "0535 000 00 00",
    "address": "Test Mah. Deneme Sok. No: 1",
    "city": "Istanbul",
    "zip_code": "34000",
}


class CheckoutFake(FakeIyzico):
    """FakeIyzico that also keeps each checkout initialize request body."""

    def __init__(self) -> None:
        super().__init__()
        self.initialized: list[dict[str, Any]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v2/subscription/checkoutform/initialize":
            self.initialized.append(json.loads(request.content))
        return super().handler(request)


def _kvkk() -> dict[str, str]:
    """What the page sends: the Turkish text it showed, by its own SHA-256."""
    return {"version": VERSION, "sha256": hashlib.sha256(KVKK_TR).hexdigest(), "locale": "tr"}


@pytest.fixture
async def iyz(monkeypatch: pytest.MonkeyPatch, redis: Redis) -> AsyncIterator[CheckoutFake]:
    fake = CheckoutFake()
    host = {"url": "https://sandbox-api.iyzipay.com"}

    def client() -> IyzicoClient:
        return IyzicoClient(
            SecretStr("test-api-key"),
            SecretStr("test-secret-key"),
            host["url"],
            transport=httpx.MockTransport(fake.handler),
        )

    s = get_settings()
    monkeypatch.setattr(IyzicoClient, "from_settings", staticmethod(client))
    monkeypatch.setattr(s, "iyzico_api_key", SecretStr("test-api-key"))
    monkeypatch.setattr(s, "iyzico_secret_key", SecretStr("test-secret-key"))
    legal = Path(tempfile.mkdtemp())
    (legal / f"kvkk-{VERSION}.txt").write_bytes(KVKK_EN)
    (legal / f"kvkk-{VERSION}.tr.txt").write_bytes(KVKK_TR)
    monkeypatch.setattr(s, "legal_dir", str(legal))
    monkeypatch.setattr(s, "kvkk_notice_version", VERSION)
    monkeypatch.setattr(s, "kvkk_notice_sha256", hashlib.sha256(KVKK_EN).hexdigest())
    monkeypatch.setattr(s, "kvkk_notice_sha256_tr", hashlib.sha256(KVKK_TR).hexdigest())
    fake.host = host  # type: ignore[attr-defined]
    added: list[
        str
    ] = []  # catalogue rows this test adds (removed after: the catalogue tests create their own)
    async with db_session(DbContext.system()) as session:
        for env in ("sandbox", "live"):
            for key in ("starter", "pro"):
                ref = (
                    await session.execute(
                        insert(IyzicoCatalog)
                        .values(
                            environment=env, kind="plan", key=key, name=key,
                            reference_code=f"plan-{uuid.uuid4()}", guardhub_plan=key,
                        )
                        .on_conflict_do_nothing()
                        .returning(IyzicoCatalog.reference_code)
                    )
                ).scalar()  # fmt: skip
                if ref:
                    added.append(ref)
        await session.execute(update(BillingPlan).where(BillingPlan.key == "pro").values(public=True))
    await redis.flushdb()
    yield fake
    await redis.flushdb()
    async with db_session(DbContext.system()) as session:
        await session.execute(update(BillingPlan).where(BillingPlan.key == "pro").values(public=False))
        await session.execute(delete(IyzicoCatalog).where(IyzicoCatalog.reference_code.in_(added)))


async def _user_id(email: str) -> uuid.UUID:
    async with db_session(DbContext.system()) as session:
        return (await session.execute(select(User.id).where(User.email == email))).scalar_one()


def _rehearse(monkeypatch: pytest.MonkeyPatch, *user_ids: uuid.UUID) -> None:
    monkeypatch.setattr(get_settings(), "iyzico_sandbox_checkout_user_ids", ",".join(map(str, user_ids)))


async def _pay(fake: CheckoutFake, row_id: str, *, status: str | None) -> None:
    """What iyzico would hold once the buyer left its form: an ACTIVE subscription, or a failure."""
    async with db_session(DbContext.system()) as session:
        row = await session.get(IyzicoSubscription, uuid.UUID(row_id))
        assert row is not None and row.checkout_token
        token = row.checkout_token
    if status is not None:
        ref = f"sub-{uuid.uuid4()}"
        fake.checkout[token] = {"referenceCode": ref, "subscriptionStatus": status,
                                "customerReferenceCode": f"cus-{uuid.uuid4()}"}  # fmt: skip
        fake.subscription_status[ref] = status


async def _callback(row_id: str) -> httpx.Response:
    async with db_session(DbContext.system()) as session:
        row = await session.get(IyzicoSubscription, uuid.UUID(row_id))
        assert row is not None
        token = row.checkout_token
    async with new_client("198.51.100.120") as browser:
        return await browser.post(
            "/api/v1/billing/iyzico/callback",
            content=f"token={token}",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )


async def test_closed_by_default(client: httpx.AsyncClient) -> None:
    await signed_in(client)
    body = (await client.get("/api/v1/billing")).json()
    assert body["checkout_plans"] == [] and body["checkout_test"] is False and body["charging_live"] is False
    r = await client.post("/api/v1/billing/checkout", json={"plan": "pro", "kvkk": _kvkk(), "buyer": BUYER})
    assert r.status_code == 409 and r.json()["error"]["code"] == "billing_not_live"
    assert (await client.get("/api/v1/legal/kvkk")).status_code == 404  # nothing published


async def test_sandbox_rehearsal_needs_kvkk_and_valid_details_and_never_changes_the_plan(
    client: httpx.AsyncClient, iyz: CheckoutFake, monkeypatch: pytest.MonkeyPatch
) -> None:
    email, _ = await signed_in(client)
    user_id = await _user_id(email)
    assert (await client.get("/api/v1/billing")).json()["checkout_plans"] == []  # not on the list
    _rehearse(monkeypatch, user_id)
    view = (await client.get("/api/v1/billing")).json()
    assert view["checkout_plans"] == ["pro"] and view["checkout_test"] is True  # starter isn't public

    notice = (await client.get("/api/v1/legal/kvkk", params={"locale": "tr"})).json()
    assert notice["version"] == VERSION and notice["locale"] == "tr"
    assert notice["text_sha256"] == hashlib.sha256(KVKK_TR).hexdigest()
    for stale in (
        {**_kvkk(), "sha256": "0" * 64},
        {**_kvkk(), "sha256": hashlib.sha256(KVKK_EN).hexdigest()},  # not the text it was shown
        {**_kvkk(), "version": "2026-01-01"},
    ):
        r = await client.post("/api/v1/billing/checkout", json={"plan": "pro", "kvkk": stale, "buyer": BUYER})
        assert r.status_code == 422 and r.json()["error"]["code"] == "kvkk_consent_required"
    bad = {**BUYER, "identity_number": "11111111111"}
    r = await client.post("/api/v1/billing/checkout", json={"plan": "pro", "kvkk": _kvkk(), "buyer": bad})
    assert r.status_code == 422
    r = await client.post(
        "/api/v1/billing/checkout", json={"plan": "starter", "kvkk": _kvkk(), "buyer": BUYER}
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "plan_not_available"
    assert iyz.initialized == []  # nothing reached iyzico yet

    r = await client.post("/api/v1/billing/checkout", json={"plan": "pro", "kvkk": _kvkk(), "buyer": BUYER})
    assert r.status_code == 200, r.text
    form = r.json()
    assert form["environment"] == "sandbox" and form["test"] is True and form["checkout_form_content"]
    (sent,) = iyz.initialized
    assert sent["customer"]["identityNumber"] == TCKN and sent["customer"]["gsmNumber"] == "+905350000000"
    assert sent["customer"]["email"] == email and sent["callbackUrl"].endswith("/billing/iyzico/callback")

    async with db_session(DbContext.system()) as session:
        row = await session.get(IyzicoSubscription, uuid.UUID(form["id"]))
        assert row is not None and row.test is True and row.kvkk_consent_id is not None
        consent = await session.get(KvkkConsent, row.kvkk_consent_id)
        assert consent is not None and consent.user_id == user_id and consent.consent_version == VERSION
        assert (consent.consent_sha256, consent.locale) == (hashlib.sha256(KVKK_TR).hexdigest(), "tr")
        profile = await session.get(BillingProfile, user_id)
        assert profile is not None and TCKN not in profile.details_enc and "Deneme" not in profile.details_enc
        audits = (
            (await session.execute(select(AuditLog).where(AuditLog.target == str(user_id)))).scalars().all()
        )
    assert {a.action for a in audits} >= {"billing.kvkk_accepted", "billing.iyzico_checkout_started"}
    assert all(
        TCKN not in json.dumps(a.metadata_) and "+90535" not in json.dumps(a.metadata_) for a in audits
    )

    saved = (await client.get("/api/v1/billing/buyer")).json()
    assert saved["identity_number_last2"] == "46" and "identity_number" not in saved

    await _pay(iyz, form["id"], status="ACTIVE")
    r = await _callback(form["id"])
    assert r.status_code == 303 and r.headers["location"].endswith("/account/plan?checkout=done&test=1")
    async with db_session(DbContext.system()) as session:
        row = await session.get(IyzicoSubscription, uuid.UUID(form["id"]))
        sub = (await session.execute(select(Subscription).where(Subscription.user_id == user_id))).scalar()
    assert row is not None and row.billing_status == "active"
    assert sub is None or sub.plan == "free"  # a sandbox rehearsal never changes the plan

    r = await client.post("/api/v1/billing/checkout", json={"plan": "pro", "kvkk": _kvkk(), "buyer": BUYER})
    assert r.status_code == 409 and r.json()["error"]["code"] == "subscription_exists"


async def test_a_failed_payment_is_recorded_and_sends_the_buyer_back(
    client: httpx.AsyncClient, iyz: CheckoutFake, monkeypatch: pytest.MonkeyPatch
) -> None:
    email, _ = await signed_in(client)
    _rehearse(monkeypatch, await _user_id(email))
    r = await client.post("/api/v1/billing/checkout", json={"plan": "pro", "kvkk": _kvkk(), "buyer": BUYER})
    assert r.status_code == 200, r.text
    await _pay(iyz, r.json()["id"], status=None)  # iyzico: the form's payment failed
    cb = await _callback(r.json()["id"])
    assert cb.headers["location"].endswith("/account/plan?checkout=cancelled&test=1")
    async with db_session(DbContext.system()) as session:
        row = await session.get(IyzicoSubscription, uuid.UUID(r.json()["id"]))
    assert row is not None and row.billing_status == "failed"


async def test_buyer_details_stay_with_their_tenant(
    client: httpx.AsyncClient, iyz: CheckoutFake, monkeypatch: pytest.MonkeyPatch
) -> None:
    email, _ = await signed_in(client)
    owner = await _user_id(email)
    _rehearse(monkeypatch, owner)
    r = await client.post("/api/v1/billing/checkout", json={"plan": "pro", "kvkk": _kvkk(), "buyer": BUYER})
    assert r.status_code == 200, r.text
    async with new_client("198.51.100.121") as other:
        other_email, _ = await signed_in(other)
        assert (await other.get("/api/v1/billing/buyer")).json() is None
    stranger = await _user_id(other_email)
    async with db_session(DbContext.for_user(stranger, "user")) as session:
        assert (await session.execute(select(BillingProfile))).scalars().all() == []  # RLS
        assert (await session.execute(select(KvkkConsent))).scalars().all() == []


async def test_live_active_subscription_sets_the_plan(
    client: httpx.AsyncClient, iyz: CheckoutFake, monkeypatch: pytest.MonkeyPatch
) -> None:
    email, _ = await signed_in(client)
    user_id = await _user_id(email)
    iyz.host["url"] = "https://api.iyzipay.com"  # type: ignore[attr-defined]
    s = get_settings()
    assert (await client.get("/api/v1/billing")).json()["checkout_plans"] == []  # live host, switch off
    monkeypatch.setattr(s, "billing_charging_enabled", True)
    view = (await client.get("/api/v1/billing")).json()
    assert (
        view["charging_live"] is True and view["checkout_plans"] == ["pro"] and view["checkout_test"] is False
    )
    r = await client.post("/api/v1/billing/checkout", json={"plan": "pro", "kvkk": _kvkk(), "buyer": BUYER})
    assert r.status_code == 200, r.text
    assert r.json()["environment"] == "live" and r.json()["test"] is False
    await _pay(iyz, r.json()["id"], status="ACTIVE")
    cb = await _callback(r.json()["id"])
    assert cb.headers["location"].endswith("/account/plan?checkout=done")
    async with db_session(DbContext.system()) as session:
        sub = (
            await session.execute(select(Subscription).where(Subscription.user_id == user_id))
        ).scalar_one()
    assert (sub.plan, sub.provider) == ("pro", "iyzico")
    async with new_client("198.51.100.122") as anon:
        assert (await anon.get("/api/v1/public/plans")).json()["purchasable"] == ["pro"]
