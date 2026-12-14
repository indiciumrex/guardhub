"""The customer's checkout: plan -> KVKK consent -> buyer details -> iyzico's Subscription
Checkout Form. GuardHub never sees card data (iyzico's hosted form collects it).

Gates, all on the server:
- A checkout opens only where `billing.service.checkout_environment` says so: live (charging
  live, the founder's switch) or the sandbox rehearsal (listed test users, sandbox host only;
  those rows are test rows and never change a plan). Both need the published KVKK notice.
- The buyer must accept exactly the published KVKK text they were shown: its version and that
  text's own SHA-256 (English or the pinned Turkish file) are sent back and must match; the
  acceptance (user, version, SHA-256, language) is stored (kvkk_consents) and tied to the
  checkout row.
- The buyer's details (name, Turkish identity number, phone, billing address) are what iyzico
  requires. They are validated here, sealed with the keyring (billing_profiles, RLS: the tenant's
  own row) and sent only to iyzico. They are never logged or written to the audit trail.
- The outcome (subscription state) comes only from iyzico, re-fetched server-to-server
  (iyzico_subscriptions); the plan changes only for a live, non-test ACTIVE subscription.
"""

from __future__ import annotations

import json
import re
import unicodedata
import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator, Field, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from guardhub_api.auth.security import SessionClaims
from guardhub_api.billing import entitlements
from guardhub_api.billing import iyzico_subscriptions as subs
from guardhub_api.billing import service as billing
from guardhub_api.billing.entitlements import PlanKey
from guardhub_api.billing.iyzico import IyzicoClient, IyzicoConfigError
from guardhub_api.common import audit, ratelimit
from guardhub_api.common.errors import ConflictError, ServiceUnavailableError, UnprocessableError
from guardhub_api.common.redis import get_redis
from guardhub_api.config import get_settings
from guardhub_api.db.models import (
    BillingPlan,
    BillingProfile,
    IyzicoSubscription,
    KvkkConsent,
    Subscription,
    User,
)
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.legal import published_kvkk

CHECKOUT_PER_HOUR = 5
LIVE_STATES = ("active", "pending", "past_due")


def _clean(value: object) -> object:
    """Trim, normalise (NFC) and refuse control characters in free text."""
    if not isinstance(value, str):
        return value
    text = unicodedata.normalize("NFC", value).strip()
    if any(unicodedata.category(ch).startswith("C") for ch in text):
        raise ValueError("control characters are not allowed")
    return re.sub(r"\s+", " ", text)


Text = Annotated[str, BeforeValidator(_clean)]


def valid_tckn(number: str) -> bool:
    """The Turkish identity number's own checksum (11 digits, not starting with 0)."""
    if not re.fullmatch(r"[1-9][0-9]{10}", number):
        return False
    d = [int(c) for c in number]
    tenth = ((d[0] + d[2] + d[4] + d[6] + d[8]) * 7 - (d[1] + d[3] + d[5] + d[7])) % 10
    return d[9] == tenth and d[10] == sum(d[:10]) % 10


def normalise_phone(raw: str) -> str | None:
    """A Turkish mobile number as +905XXXXXXXXX (iyzico's gsmNumber), or None."""
    digits = re.sub(r"[\s().-]", "", raw)
    if digits.startswith("+"):
        digits = digits[1:]
    if digits.startswith("90") and len(digits) == 12:
        digits = digits[2:]
    elif digits.startswith("0") and len(digits) == 11:
        digits = digits[1:]
    return f"+90{digits}" if re.fullmatch(r"5[0-9]{9}", digits) else None


class BuyerDetails(BaseModel):
    """What iyzico requires of a buyer. Validated strictly; never logged."""

    first_name: Text = Field(min_length=1, max_length=50)
    last_name: Text = Field(min_length=1, max_length=50)
    identity_number: str = Field(min_length=11, max_length=11)
    phone: str = Field(min_length=10, max_length=20)
    address: Text = Field(min_length=5, max_length=200)
    city: Text = Field(min_length=2, max_length=50)
    zip_code: Text = Field(default="", max_length=10)

    @field_validator("identity_number")
    @classmethod
    def _tckn(cls, v: str) -> str:
        if not valid_tckn(v.strip()):
            raise ValueError("not a valid Turkish identity number")
        return v.strip()

    @field_validator("phone")
    @classmethod
    def _phone(cls, v: str) -> str:
        phone = normalise_phone(v)
        if phone is None:
            raise ValueError("not a Turkish mobile number")
        return phone

    @field_validator("zip_code")
    @classmethod
    def _zip(cls, v: str) -> str:
        if v and not re.fullmatch(r"[0-9]{5}", v):
            raise ValueError("a postal code has 5 digits")
        return v


class KvkkAcceptance(BaseModel):
    version: str = Field(min_length=1, max_length=40)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    locale: Literal["en", "tr"] = "tr"


class CheckoutRequest(BaseModel):
    plan: PlanKey
    kvkk: KvkkAcceptance
    buyer: BuyerDetails


class CheckoutForm(BaseModel):
    """iyzico's form for the browser to render (it carries a one-time form token)."""

    id: uuid.UUID
    checkout_form_content: str
    token_expire_time: int | None
    environment: Literal["live", "sandbox"]
    test: bool


class SavedBuyer(BaseModel):
    """The buyer's saved details for the form, for the owner only (identity number masked)."""

    first_name: str
    last_name: str
    identity_number_last2: str
    phone: str
    address: str
    city: str
    zip_code: str


def _aad(user_id: uuid.UUID) -> bytes:
    """The tenant id, as ops/rotate_encryption_key.py rebuilds it (aad column user_id)."""
    return str(user_id).encode()


def seal(user_id: uuid.UUID, buyer: BuyerDetails) -> str:
    return get_settings().keyring.encrypt(buyer.model_dump_json(), _aad(user_id))


def unseal(user_id: uuid.UUID, sealed: str) -> BuyerDetails:
    return BuyerDetails.model_validate(json.loads(get_settings().keyring.decrypt(sealed, _aad(user_id))))


def iyzico_customer(buyer: BuyerDetails, email: str) -> dict[str, object]:
    address = {
        "contactName": f"{buyer.first_name} {buyer.last_name}",
        "city": buyer.city,
        "country": "Turkey",
        "address": buyer.address,
        **({"zipCode": buyer.zip_code} if buyer.zip_code else {}),
    }
    return {
        "name": buyer.first_name,
        "surname": buyer.last_name,
        "email": email,
        "gsmNumber": buyer.phone,
        "identityNumber": buyer.identity_number,
        "billingAddress": address,
        "shippingAddress": address,
    }


async def saved_buyer(claims: SessionClaims) -> SavedBuyer | None:
    async with db_session(DbContext.for_user(claims.user_id, claims.role)) as session:
        row = await session.get(BillingProfile, claims.user_id)
    if row is None or row.user_id != claims.user_id:
        return None
    buyer = unseal(claims.user_id, row.details_enc)
    return SavedBuyer(
        first_name=buyer.first_name,
        last_name=buyer.last_name,
        identity_number_last2=buyer.identity_number[-2:],
        phone=buyer.phone,
        address=buyer.address,
        city=buyer.city,
        zip_code=buyer.zip_code,
    )


async def _save_profile(session: AsyncSession, user_id: uuid.UUID, buyer: BuyerDetails) -> None:
    sealed = seal(user_id, buyer)
    row = await session.get(BillingProfile, user_id)
    if row is None:
        session.add(BillingProfile(user_id=user_id, details_enc=sealed))
    else:
        row.details_enc, row.updated_at = sealed, datetime.now(UTC)
    await session.flush()


async def _check_plan(session: AsyncSession, user_id: uuid.UUID, plan: str, environment: str) -> None:
    now = datetime.now(UTC)
    row = await session.get(BillingPlan, plan)
    sub = (await session.execute(select(Subscription).where(Subscription.user_id == user_id))).scalar()
    current = await session.get(BillingPlan, billing.effective_plan(sub, now))
    sellable = await billing.catalog_plans(session, environment)
    if (
        row is None
        or not row.public
        or plan not in entitlements.PAID_PLANS
        or current is None
        or row.rank <= current.rank
        or plan not in sellable
    ):
        raise UnprocessableError("plan_not_available", "This plan cannot be bought here.")
    open_sub = (
        await session.execute(
            select(IyzicoSubscription.id).where(
                IyzicoSubscription.user_id == user_id,
                IyzicoSubscription.environment == environment,
                IyzicoSubscription.billing_status.in_(LIVE_STATES),
            )
        )
    ).first()
    if open_sub is not None:
        raise ConflictError("subscription_exists", "This account already has a subscription.")


async def start(claims: SessionClaims, req: CheckoutRequest) -> CheckoutForm:
    environment = billing.checkout_environment(claims.user_id)
    if environment is None:
        raise ConflictError("billing_not_live", "Payments are not switched on.")
    notice = published_kvkk(req.kvkk.locale)
    # the text the buyer was shown, byte for byte: its version and its own SHA-256
    if notice is None or (req.kvkk.version, req.kvkk.sha256) != (notice.version, notice.text_sha256):
        raise UnprocessableError("kvkk_consent_required", "Accept the current KVKK notice to continue.")
    await ratelimit.enforce(
        get_redis(), "iyzico-checkout", str(claims.user_id), limit=CHECKOUT_PER_HOUR, window=3600
    )
    try:
        client = IyzicoClient.from_settings()
    except IyzicoConfigError as exc:
        raise ServiceUnavailableError(
            "checkout_unavailable", "The payment page could not be opened."
        ) from exc
    if subs.environment(client) != environment:
        raise ConflictError("billing_not_live", "Payments are not switched on.")
    async with db_session(DbContext.system()) as session:
        await _check_plan(session, claims.user_id, req.plan, environment)
        user = await session.get(User, claims.user_id)
    if user is None:
        raise UnprocessableError("plan_not_available", "This plan cannot be bought here.")
    async with db_session(DbContext.for_user(claims.user_id, claims.role)) as session:
        await _save_profile(session, claims.user_id, req.buyer)
        consent = KvkkConsent(
            user_id=claims.user_id,
            consent_version=notice.version,
            consent_sha256=notice.text_sha256,
            locale=notice.locale,
        )
        session.add(consent)
        await session.flush()
        consent_id = consent.id
        await audit.record(
            session,
            actor=f"user:{claims.user_id}",
            action="billing.kvkk_accepted",
            target=str(claims.user_id),
            metadata={"version": notice.version, "sha256": notice.text_sha256, "locale": notice.locale},
        )
    try:
        started = await subs.initialize_checkout(
            client,
            claims.user_id,
            req.plan,
            iyzico_customer(req.buyer, user.email),
            test=environment == "sandbox",
            kvkk_consent_id=consent_id,
            actor=f"user:{claims.user_id}",
        )
    except (subs.IyzicoError, IyzicoConfigError, OSError) as exc:
        raise ServiceUnavailableError(
            "checkout_unavailable", "The payment page could not be opened."
        ) from exc
    return CheckoutForm(
        id=started.subscription_id,
        checkout_form_content=started.checkout_form_content,
        token_expire_time=started.token_expire_time,
        environment=environment,
        test=environment == "sandbox",
    )
