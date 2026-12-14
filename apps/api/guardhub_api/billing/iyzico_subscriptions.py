"""iyzico subscriptions (Subscription Checkout Form). Charging stays OFF; sandbox first.

Trust model:
- GuardHub never sees card data: iyzico's hosted Subscription Checkout Form collects it.
- iyzico's answer is the ONLY source of subscription state. The callback (browser POST) and the
  webhook (iyzico POST) are only triggers: each leads to a server-to-server re-fetch through
  billing-egress (ADR-0010), GET /v2/subscription/checkoutform/{token} and
  GET /v2/subscription/subscriptions/{ref}. Nothing in their bodies is trusted for state.
- A periodic reconcile (api process, Redis-locked) re-fetches every open subscription, so
  correctness never depends on webhook delivery; the webhook only makes it faster.
- The webhook signature (X-IYZ-SIGNATURE-V3) is an extra layer: when the header is present and
  the merchant id is configured it must verify, otherwise the notification is dropped. Without
  the header the re-fetch alone is authoritative.
- The webhook endpoint always answers 200 with the same body (no enumeration). Unknown or
  malformed references are ignored without a re-fetch; each notification is processed once
  (billing_events); re-fetches are rate-limited per subscription and per caller.
- A checkout starts from the customer route (billing/checkout.py: published KVKK notice accepted,
  buyer details, charging live or the sandbox rehearsal) or from the ops CLI against the sandbox
  (`python -m guardhub_api.billing.iyzico_ops`, synthetic test tenant). Both use
  `initialize_checkout`.
- Sandbox/test rows never change a tenant's plan; only a live, non-test ACTIVE subscription does,
  and only while charging is live.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from pydantic import BaseModel
from redis.exceptions import RedisError
from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert

from guardhub_api.auth.security import SessionClaims
from guardhub_api.billing import service as billing_service
from guardhub_api.billing.iyzico import (
    REF_RE,
    IyzicoClient,
    IyzicoConfigError,
    subscription_webhook_signature,
)
from guardhub_api.common import audit, ratelimit
from guardhub_api.common.redis import get_redis
from guardhub_api.config import get_settings
from guardhub_api.db.models import BillingEvent, IyzicoCatalog, IyzicoSubscription, User
from guardhub_api.db.session import DbContext, db_session

log = logging.getLogger(__name__)

PROVIDER = "iyzico"
# iyzico subscriptionStatus -> the tenant's billing status
STATUS_MAP = {
    "ACTIVE": "active",
    "PENDING": "pending",
    "UNPAID": "past_due",
    "UPGRADED": "upgraded",
    "CANCELED": "canceled",
    "EXPIRED": "expired",
}
OPEN_BILLING = ("checkout", "active", "pending", "past_due")
EVENT_TYPES = frozenset({"subscription.order.success", "subscription.order.failure"})
SIGNATURE_HEADER = "x-iyz-signature-v3"


@dataclass(frozen=True, slots=True)
class PlanSpec:
    key: str
    name: str
    price: str
    guardhub_plan: str


PRODUCT_NAME = "GuardHub"
# Starting prices (the founder's proposal, 2026-12-08). A plan is changed by its reference code;
# guardhub_plan is the plan a live ACTIVE subscription will give (applied only after go-live).
PLANS = (
    PlanSpec("starter", "Başlangıç", "499.00", "starter"),  # noqa: RUF001 (Turkish name)
    PlanSpec("pro", "Pro", "1499.00", "pro"),
)


async def public_price_list() -> billing_service.PublicPlans:
    """GET /public/plans' answer: the price list with these list prices. The admin console's
    module summary (modules/status.py) reads this same function, so the two never drift."""
    return await billing_service.public_plans({p.key: p.price for p in PLANS})


# a form not completed within this time is over (iyzico tokens live ~30 minutes)
CHECKOUT_STALE_AFTER = timedelta(minutes=45)
REFETCH_COOLDOWN_SECONDS = 30
RECONCILE_TICK_SECONDS = 60
RECONCILE_BATCH = 50


class IyzicoError(RuntimeError):
    """iyzico refused a call. Carries only iyzico's error code, never a key or a card detail."""

    def __init__(self, what: str, code: str | None) -> None:
        super().__init__(f"{what}: iyzico error {code or 'unknown'}")
        self.code = code


def environment(client: IyzicoClient) -> str:
    return "sandbox" if client.is_sandbox else "live"


def map_status(iyzico_status: str) -> str | None:
    return STATUS_MAP.get(iyzico_status.upper())


# ---- catalogue -----------------------------------------------------------------------------


async def _existing_product(client: IyzicoClient) -> dict[str, Any] | None:
    """iyzico's active product named PRODUCT_NAME, with its pricing plans, if there is one."""
    res = await client.list_products()
    if not res.ok:
        raise IyzicoError("product list", res.error_code)
    items = (res.data.get("data") or {}).get("items") or []
    found = [p for p in items if p.get("name") == PRODUCT_NAME and p.get("status") == "ACTIVE"]
    return found[0] if found else None


def _existing_plan(product: dict[str, Any] | None, product_ref: str, spec: PlanSpec) -> dict[str, Any] | None:
    """An active monthly TRY plan of that product with the spec's name and price."""
    if not product or product.get("referenceCode") != product_ref:
        return None
    for plan in product.get("pricingPlans") or []:
        if (
            plan.get("name") == spec.name
            and plan.get("status") == "ACTIVE"
            and plan.get("currencyCode") == "TRY"
            and plan.get("paymentInterval") == "MONTHLY"
            and Decimal(str(plan.get("price"))) == Decimal(spec.price)
        ):
            return dict(plan)
    return None


async def ensure_catalog(client: IyzicoClient) -> list[IyzicoCatalog]:
    """Create the product and the two plans in iyzico once per environment, storing the
    reference codes iyzico returns. Idempotent: existing rows are kept as they are, and a product
    or plan already in iyzico under the same name (and price) is adopted, never duplicated."""
    env = environment(client)
    async with db_session(DbContext.system()) as session:
        product = await session.get(IyzicoCatalog, (env, "product", "guardhub"))
        existing = await _existing_product(client)
        if product is None:
            ref = str((existing or {}).get("referenceCode", ""))
            if not existing:
                res = await client.create_product(PRODUCT_NAME, "GuardHub website security monitoring")
                ref = str((res.data.get("data") or {}).get("referenceCode", ""))
                if not res.ok:
                    raise IyzicoError("product create", res.error_code)
            if not REF_RE.fullmatch(ref):
                raise IyzicoError("product create", None)
            product = IyzicoCatalog(
                environment=env, kind="product", key="guardhub", reference_code=ref, name=PRODUCT_NAME
            )
            session.add(product)
            await session.flush()
        for spec in PLANS:
            if await session.get(IyzicoCatalog, (env, "plan", spec.key)) is not None:
                continue
            same = _existing_plan(existing, product.reference_code, spec)
            ref = str((same or {}).get("referenceCode", ""))
            if same is None:
                res = await client.create_pricing_plan(
                    product.reference_code, name=spec.name, price=spec.price, currency="TRY"
                )
                ref = str((res.data.get("data") or {}).get("referenceCode", ""))
                if not res.ok:
                    raise IyzicoError(f"plan create {spec.key}", res.error_code)
            if not REF_RE.fullmatch(ref):
                raise IyzicoError(f"plan create {spec.key}", None)
            session.add(
                IyzicoCatalog(
                    environment=env,
                    kind="plan",
                    key=spec.key,
                    reference_code=ref,
                    product_reference_code=product.reference_code,
                    name=spec.name,
                    price=Decimal(spec.price),
                    currency="TRY",
                    payment_interval="MONTHLY",
                    interval_count=1,
                    guardhub_plan=spec.guardhub_plan,
                )
            )
            await session.flush()
        rows = (
            (await session.execute(select(IyzicoCatalog).where(IyzicoCatalog.environment == env)))
            .scalars()
            .all()
        )
        await audit.record(
            session,
            actor="system:billing:iyzico",
            action="billing.iyzico_catalog_ensured",
            target=env,
            metadata={r.key: r.reference_code for r in rows},
        )
        return list(rows)


# ---- checkout --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CheckoutStarted:
    subscription_id: uuid.UUID
    token: str
    checkout_form_content: str
    token_expire_time: int | None


async def catalog_plan_ref(environment: str, plan_key: str) -> str | None:
    """The iyzico pricing plan's reference code for a GuardHub plan in this environment."""
    async with db_session(DbContext.system()) as session:
        row = await session.get(IyzicoCatalog, (environment, "plan", plan_key))
        return row.reference_code if row is not None else None


def callback_url() -> str:
    return get_settings().public_base_url.rstrip("/") + "/api/v1/billing/iyzico/callback"


def webhook_url() -> str:
    return get_settings().public_base_url.rstrip("/") + "/api/v1/billing/webhook/iyzico"


async def initialize_checkout(
    client: IyzicoClient,
    user_id: uuid.UUID,
    plan_key: str,
    customer: dict[str, Any],
    *,
    test: bool,
    kvkk_consent_id: uuid.UUID | None,
    actor: str,
) -> CheckoutStarted:
    """Ask iyzico for a Subscription Checkout Form and record the row (state: checkout). The
    customer block (iyzico's buyer fields) goes to iyzico only; it is never stored here or
    logged. A sandbox row is always a test row."""
    env = environment(client)
    test = test or env == "sandbox"
    plan_ref = await catalog_plan_ref(env, plan_key)
    async with db_session(DbContext.system()) as session:
        user = await session.get(User, user_id)
    if plan_ref is None:
        raise IyzicoConfigError(f"no {env} plan {plan_key!r}: run the catalog step first")
    if user is None:
        raise IyzicoConfigError("no such tenant")
    row_id = uuid.uuid4()
    res = await client.checkout_initialize(
        {
            "locale": "tr",
            "conversationId": str(row_id),
            "callbackUrl": callback_url(),
            "pricingPlanReferenceCode": plan_ref,
            "subscriptionInitialStatus": "ACTIVE",
            "customer": customer,
        }
    )
    token = str(res.data.get("token", ""))
    content = res.data.get("checkoutFormContent")
    if not res.ok or not REF_RE.fullmatch(token) or not isinstance(content, str):
        raise IyzicoError("checkout initialize", res.error_code)
    async with db_session(DbContext.system()) as session:
        session.add(
            IyzicoSubscription(
                id=row_id,
                user_id=user_id,
                environment=env,
                plan_key=plan_key,
                pricing_plan_reference_code=plan_ref,
                checkout_token=token,
                test=test,
                kvkk_consent_id=kvkk_consent_id,
            )
        )
        await audit.record(
            session,
            actor=actor,
            action="billing.iyzico_checkout_started",
            target=str(user_id),
            metadata={"plan": plan_key, "environment": env, "test": str(test).lower()},
        )
    expire = res.data.get("tokenExpireTime")
    return CheckoutStarted(row_id, token, content, int(expire) if isinstance(expire, int) else None)


async def start_test_checkout(
    client: IyzicoClient, user_id: uuid.UUID, plan_key: str, customer: dict[str, Any]
) -> CheckoutStarted:
    """A sandbox checkout for an end-to-end test (ops CLI only). `customer` is synthetic test
    data, never a real person's. The row is marked test: it never changes a plan."""
    if not client.is_sandbox:
        raise IyzicoConfigError("test checkouts run against the sandbox only")
    return await initialize_checkout(
        client, user_id, plan_key, customer, test=True, kvkk_consent_id=None, actor="system:billing:iyzico"
    )


# ---- re-fetch (the only writer of state) --------------------------------------------------


async def _set_state(
    row: IyzicoSubscription, iyzico_status: str, billing_status: str, now: datetime, *, error: str | None
) -> bool:
    changed = (row.iyzico_status, row.billing_status) != (iyzico_status, billing_status)
    row.iyzico_status, row.billing_status = iyzico_status, billing_status
    row.last_synced_at, row.sync_requested_at, row.updated_at = now, None, now
    row.last_error_code = error
    return changed


async def sync_checkout(
    client: IyzicoClient, row_id: uuid.UUID, *, completed: bool = False
) -> IyzicoSubscription | None:
    """A checkout row (no subscription yet): ask iyzico for the form's result by token.
    `completed`: the callback says the customer left the form, so a failure is final. Otherwise
    a failure is final only once the form is stale (the customer may still be on it)."""
    async with db_session(DbContext.system()) as session:
        row = await session.get(IyzicoSubscription, row_id)
        if row is None or row.checkout_token is None:
            return None
        token = row.checkout_token
    res = await client.checkout_result(token)
    now = datetime.now(UTC)
    data = res.data.get("data") if isinstance(res.data.get("data"), dict) else {}
    assert isinstance(data, dict)
    async with db_session(DbContext.system()) as session:
        row = await session.get(IyzicoSubscription, row_id, with_for_update=True)
        assert row is not None
        before = row.billing_status
        if res.ok and REF_RE.fullmatch(str(data.get("referenceCode", ""))):
            row.subscription_reference_code = str(data["referenceCode"])
            cust = str(data.get("customerReferenceCode", ""))
            row.customer_reference_code = cust if REF_RE.fullmatch(cust) else row.customer_reference_code
            status = str(data.get("subscriptionStatus", "")).upper()
            billing = map_status(status)
            if billing is None:
                row.last_error_code, row.last_synced_at = "unknown_status", now
            else:
                await _set_state(row, status, billing, now, error=None)
        elif res.data.get("status") == "failure" and (
            completed or now - row.created_at > CHECKOUT_STALE_AFTER
        ):
            await _set_state(row, "FAILED", "failed", now, error=(res.error_code or "checkout_failed")[:64])
        else:  # iyzico unreachable or the form still open: try again later
            row.last_error_code, row.last_synced_at = (res.error_code or f"http_{res.http_status}")[:64], now
        await _record_change(session, row, before)
        await session.flush()  # persist before detaching (expunge drops unflushed changes)
        session.expunge(row)
    # the form's result may already say ACTIVE: connect the plan here too (a later
    # sync_subscription then sees "already active" and would not)
    await _connect_plan(row, before)
    return row


async def sync_subscription(client: IyzicoClient, row_id: uuid.UUID) -> IyzicoSubscription | None:
    async with db_session(DbContext.system()) as session:
        row = await session.get(IyzicoSubscription, row_id)
        if row is None:
            return None
        ref = row.subscription_reference_code
    if ref is None:
        return await sync_checkout(client, row_id)
    res = await client.get_subscription(ref)
    now = datetime.now(UTC)
    data = res.data.get("data") if isinstance(res.data.get("data"), dict) else {}
    assert isinstance(data, dict)
    async with db_session(DbContext.system()) as session:
        row = await session.get(IyzicoSubscription, row_id, with_for_update=True)
        assert row is not None
        before = row.billing_status
        status = str(data.get("subscriptionStatus", "")).upper()
        billing = map_status(status) if res.ok and str(data.get("referenceCode", "")) == ref else None
        if billing is None:
            row.last_error_code = (
                res.error_code or ("unknown_status" if res.ok else f"http_{res.http_status}")
            )[:64]
            row.last_synced_at = now
        else:
            await _set_state(row, status, billing, now, error=None)
        await _record_change(session, row, before)
        await session.flush()  # persist before detaching (expunge drops unflushed changes)
        session.expunge(row)
    await _connect_plan(row, before)
    return row


async def _connect_plan(row: IyzicoSubscription, before: str) -> bool:
    """The automatic path to the account's plan (billing/entitlements.py): a live, non-test
    subscription that became ACTIVE sets the plan it was sold as. Inert while charging is off
    (billing.service.apply_provider_plan refuses); sandbox and test rows never change a plan."""
    if row.billing_status != "active" or before == "active" or row.test or row.environment != "live":
        return False
    spec = next((p for p in PLANS if p.key == row.plan_key), None)
    if spec is None:
        return False
    return await billing_service.apply_provider_plan(row.user_id, spec.guardhub_plan, PROVIDER)


async def _record_change(session: Any, row: IyzicoSubscription, before: str) -> None:
    if row.billing_status == before:
        return
    await audit.record(
        session,
        actor="system:billing:iyzico",
        action="billing.iyzico_status_synced",
        target=str(row.user_id),
        metadata={
            "from": before,
            "to": row.billing_status,
            "iyzico_status": row.iyzico_status,
            "environment": row.environment,
            "test": str(row.test).lower(),
        },
    )


# ---- callback (browser POST after the form) --------------------------------------------------


@dataclass(frozen=True, slots=True)
class CallbackOutcome:
    status: str | None  # the billing status iyzico's answer gave (None: unknown token)
    operator_test: bool  # an ops CLI test row (back to the admin console)
    test: bool  # a sandbox/test row (the customer's plan is not changed)


async def handle_callback(token: str) -> CallbackOutcome:
    """The token must be one GuardHub issued; the outcome comes from iyzico, never from the POST."""
    unknown = CallbackOutcome(None, False, False)
    if not REF_RE.fullmatch(token):
        return unknown
    async with db_session(DbContext.system()) as session:
        found = (
            await session.execute(
                select(
                    IyzicoSubscription.id, IyzicoSubscription.test, IyzicoSubscription.kvkk_consent_id
                ).where(IyzicoSubscription.checkout_token == token)
            )
        ).first()
    if found is None:
        return unknown
    row_id, test, consent = found
    operator = bool(test) and consent is None
    try:
        row = await sync_checkout(IyzicoClient.from_settings(), row_id, completed=True)
        if row is not None and row.subscription_reference_code:  # confirm on the subscription itself
            row = await sync_subscription(IyzicoClient.from_settings(), row_id)
    except (IyzicoConfigError, OSError, ValueError):
        log.warning("iyzico_callback_sync_failed")
        await _request_sync(row_id)
        return CallbackOutcome("checkout", operator, bool(test))
    return CallbackOutcome(row.billing_status if row else None, operator, bool(test))


async def _request_sync(row_id: uuid.UUID) -> None:
    async with db_session(DbContext.system()) as session:
        row = await session.get(IyzicoSubscription, row_id, with_for_update=True)
        if row is not None and row.sync_requested_at is None:
            row.sync_requested_at = datetime.now(UTC)


# ---- webhook (iyzico POST): a trigger only ----------------------------------------------------


def _event_id(event: dict[str, Any]) -> str:
    raw = "|".join(
        str(event.get(k, ""))
        for k in ("iyziEventType", "subscriptionReferenceCode", "orderReferenceCode", "iyziReferenceCode")
    )
    return hashlib.sha256(raw.encode()).hexdigest()


def signature_ok(event: dict[str, Any], header: str) -> bool | None:
    """True/False when the header can be checked; None when there is no header or no merchant id
    (then the re-fetch alone decides)."""
    s = get_settings()
    if not header or not s.iyzico_merchant_id:
        return None
    expected = subscription_webhook_signature(
        s.iyzico_merchant_id,
        s.iyzico_secret_key.get_secret_value(),
        str(event.get("iyziEventType", "")),
        str(event.get("subscriptionReferenceCode", "")),
        str(event.get("orderReferenceCode", "")),
        str(event.get("customerReferenceCode", "")),
    )
    return hmac.compare_digest(expected, header.strip().lower())


_SHAPE_KEY = re.compile(r"[A-Za-z0-9_.-]{1,40}")
_EVENT_TYPE = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def _ignored(
    reason: str, body: bytes, event: dict[str, Any] | None = None, bad: list[str] | None = None
) -> str:
    """Logs why a notification was set aside, with its shape only: field names, the event type
    (when it looks like one), which reference fields failed and the size. Never a value that
    identifies a customer or a payment."""
    extra: dict[str, Any] = {"reason": reason, "size": len(body)}
    if event is not None:
        extra["fields"] = sorted(k for k in event if isinstance(k, str) and _SHAPE_KEY.fullmatch(k))[:16]
        kind = event.get("iyziEventType")
        extra["event_type"] = (
            kind if isinstance(kind, str) and _EVENT_TYPE.fullmatch(kind) else type(kind).__name__
        )
    if bad:
        extra["bad_refs"] = bad
    log.info("iyzico_webhook_ignored", extra=extra)
    return f"ignored:{reason}"


LAST_WEBHOOK_KEY = "gh:iyzico:webhook:last"
LAST_WEBHOOK_TTL_SECONDS = 90 * 24 * 3600


class WebhookSeen(BaseModel):
    """The last notification that reached the webhook: when, its event type (only when it is one
    we handle) and what GuardHub did with it. Never a reference code, an amount or a customer:
    it is there so the founder can see that iyzico's panel points at the right URL."""

    at: datetime
    event_type: str | None
    outcome: str


async def last_webhook() -> WebhookSeen | None:
    try:
        raw = await get_redis().get(LAST_WEBHOOK_KEY)
        return WebhookSeen.model_validate_json(raw) if raw else None
    except (RedisError, OSError, ValueError):
        return None


async def _remember_webhook(body: bytes, outcome: str) -> None:
    kind: str | None = None
    if len(body) <= 4096:
        try:
            event = json.loads(body)
        except ValueError:
            event = None
        if isinstance(event, dict) and event.get("iyziEventType") in EVENT_TYPES:
            kind = str(event["iyziEventType"])
    seen = WebhookSeen(at=datetime.now(UTC), event_type=kind, outcome=outcome)
    try:
        await get_redis().set(LAST_WEBHOOK_KEY, seen.model_dump_json(), ex=LAST_WEBHOOK_TTL_SECONDS)
    except (RedisError, OSError):
        log.warning("iyzico_webhook_status_not_saved")


async def handle_webhook(body: bytes, signature_header: str, caller: str) -> str:
    """Returns an internal outcome for logs and tests; the HTTP answer is always the same 200.
    The outcome of everything past the rate limit is kept as the last notification seen."""
    try:
        outcome = await _handle_webhook(body, signature_header, caller)
    except Exception:
        await _remember_webhook(body, "error")
        raise
    if outcome != "rate_limited":
        await _remember_webhook(body, outcome)
    return outcome


async def _handle_webhook(body: bytes, signature_header: str, caller: str) -> str:
    redis = get_redis()
    allowed, _ = await ratelimit.hit(redis, "iyzico-webhook", caller, limit=120, window=60)
    if not allowed:
        return "rate_limited"
    if len(body) > 4096:
        return _ignored("too_large", body)
    try:
        event = json.loads(body)
    except ValueError:
        return _ignored("not_json", body)
    if not isinstance(event, dict):
        return _ignored("not_object", body)
    if event.get("iyziEventType") not in EVENT_TYPES:
        return _ignored("event_type", body, event)
    names = ("subscriptionReferenceCode", "orderReferenceCode", "customerReferenceCode")
    refs = [str(event.get(k, "")) for k in names]
    bad = [k for k, r in zip(names, refs, strict=True) if not REF_RE.fullmatch(r)]
    if bad:
        return _ignored("refs", body, event, bad)
    async with db_session(DbContext.system()) as session:
        row_id = (
            await session.execute(
                select(IyzicoSubscription.id).where(IyzicoSubscription.subscription_reference_code == refs[0])
            )
        ).scalar()
    if row_id is None:
        return _ignored("unknown_subscription", body, event)  # not ours: no re-fetch, no write
    verdict = signature_ok(event, signature_header)
    if verdict is False:
        log.warning("iyzico_webhook_signature_invalid")
        return "signature_invalid"
    async with db_session(DbContext.system()) as session:
        stored = (
            await session.execute(
                insert(BillingEvent)
                .values(
                    provider=PROVIDER,
                    event_id=_event_id(event),
                    type=str(event["iyziEventType"])[:100],
                    payload_sha256=hashlib.sha256(body).hexdigest(),
                )
                .on_conflict_do_nothing(index_elements=["provider", "event_id"])
                .returning(BillingEvent.event_id)
            )
        ).scalar()
    if stored is None:
        return "duplicate"
    if not await redis.set(f"gh:iyzico:refetch:{row_id}", "1", nx=True, ex=REFETCH_COOLDOWN_SECONDS):
        await _request_sync(row_id)  # fetched moments ago: the reconcile tick picks it up
        return "deferred"
    try:
        await sync_subscription(IyzicoClient.from_settings(), row_id)
    except (IyzicoConfigError, OSError, ValueError):
        await _request_sync(row_id)
        return "deferred"
    return "synced" if verdict is None else "synced_signed"


# ---- reconcile (correctness never depends on webhook delivery) ---------------------------------


async def reconcile_once(client: IyzicoClient, now: datetime | None = None) -> int:
    now = now or datetime.now(UTC)
    every = timedelta(seconds=get_settings().iyzico_reconcile_seconds)
    async with db_session(DbContext.system()) as session:
        ids = (
            (
                await session.execute(
                    select(IyzicoSubscription.id)
                    .where(
                        IyzicoSubscription.environment == environment(client),
                        or_(
                            IyzicoSubscription.sync_requested_at.is_not(None),
                            IyzicoSubscription.billing_status.in_(OPEN_BILLING[1:])
                            & or_(
                                IyzicoSubscription.last_synced_at.is_(None),
                                IyzicoSubscription.last_synced_at < now - every,
                            ),
                            # an open form is left alone until it is stale (or its callback came)
                            (IyzicoSubscription.billing_status == "checkout")
                            & (IyzicoSubscription.created_at < now - CHECKOUT_STALE_AFTER),
                        ),
                    )
                    .order_by(IyzicoSubscription.sync_requested_at.asc().nulls_last())
                    .limit(RECONCILE_BATCH)
                )
            )
            .scalars()
            .all()
        )
    done = 0
    for row_id in ids:
        try:
            await sync_subscription(client, row_id)
            done += 1
        except (OSError, ValueError) as exc:
            log.warning("iyzico_reconcile_failed", extra={"error": type(exc).__name__})
    return done


async def reconcile_forever() -> None:
    """Runs in the api process (the only service on billing-egress's network). One tick per
    minute across all api processes and colours (Redis lock)."""
    redis = get_redis()
    while True:
        try:
            if await redis.set("gh:iyzico:reconcile", "1", nx=True, ex=RECONCILE_TICK_SECONDS - 5):
                n = await reconcile_once(IyzicoClient.from_settings())
                if n:
                    log.info("iyzico_reconciled", extra={"rows": n})
        except asyncio.CancelledError:
            raise
        except Exception:  # never let the loop die; the next tick retries
            log.exception("iyzico_reconcile_tick_failed")
        await asyncio.sleep(RECONCILE_TICK_SECONDS)


def reconcile_configured() -> bool:
    s = get_settings()
    return bool(s.iyzico_api_key.get_secret_value() and s.iyzico_secret_key.get_secret_value())


# ---- admin view ----------------------------------------------------------------------------


class CatalogRow(BaseModel):
    environment: str
    kind: str
    key: str
    name: str
    reference_code: str
    price: str | None
    currency: str | None
    payment_interval: str | None
    guardhub_plan: str | None


class SubscriptionRow(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    email: str
    environment: str
    plan_key: str
    subscription_reference_code: str | None
    iyzico_status: str
    billing_status: str
    test: bool
    last_synced_at: datetime | None
    last_error_code: str | None
    created_at: datetime


class IyzicoAdminView(BaseModel):
    configured: bool
    environment: str | None
    merchant_id_configured: bool
    catalog: list[CatalogRow]
    subscriptions: list[SubscriptionRow]
    webhook_url: str  # paste into iyzico's panel (subscription notifications)
    last_webhook: WebhookSeen | None


async def admin_view(claims: SessionClaims) -> IyzicoAdminView:
    s = get_settings()
    env: str | None = None
    if reconcile_configured():
        try:
            env = environment(IyzicoClient.from_settings())
        except IyzicoConfigError:
            env = None
    async with db_session(DbContext(role="admin", user_id=claims.user_id)) as session:
        catalog = (
            (
                await session.execute(
                    select(IyzicoCatalog).order_by(IyzicoCatalog.environment, IyzicoCatalog.kind)
                )
            )
            .scalars()
            .all()
        )
        subs = (
            await session.execute(
                select(IyzicoSubscription, User.email)
                .join(User, User.id == IyzicoSubscription.user_id)
                .order_by(IyzicoSubscription.created_at.desc())
                .limit(200)
            )
        ).all()
    return IyzicoAdminView(
        configured=env is not None,
        environment=env,
        merchant_id_configured=bool(s.iyzico_merchant_id),
        webhook_url=webhook_url(),
        last_webhook=await last_webhook(),
        catalog=[
            CatalogRow(
                environment=c.environment,
                kind=c.kind,
                key=c.key,
                name=c.name,
                reference_code=c.reference_code,
                price=str(c.price) if c.price is not None else None,
                currency=c.currency,
                payment_interval=c.payment_interval,
                guardhub_plan=c.guardhub_plan,
            )
            for c in catalog
        ],
        subscriptions=[
            SubscriptionRow(
                id=r.id,
                user_id=r.user_id,
                email=email,
                environment=r.environment,
                plan_key=r.plan_key,
                subscription_reference_code=r.subscription_reference_code,
                iyzico_status=r.iyzico_status,
                billing_status=r.billing_status,
                test=r.test,
                last_synced_at=r.last_synced_at,
                last_error_code=r.last_error_code,
                created_at=r.created_at,
            )
            for r, email in subs
        ],
    )
