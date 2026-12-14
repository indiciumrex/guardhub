"""Subscriptions and plan limits (Phase 5C). The mechanism is built; charging stays OFF.

- An account's plan: its subscription row (none = free). A running trial counts as its plan
  until trial_ends_at; a daily job ends expired trials (back to free).
- Limits per plan (billing_plans, admin-editable, seeded with today's behaviour): sites, manual
  scans per day, concurrent manual scans, and the module tier (a module whose min_plan ranks
  above the account's plan is left out of its scans).
- A trial: once per account, only for a public plan with trial days, from free.
- A super admin assigns a plan by hand (plans.assign; billing/entitlements.py is the one writer);
  every change is audited from -> to. The plan decides the module tier and the schedules.
- The only payment provider is iyzico (billing/iyzico_subscriptions.py, billing/checkout.py). Taking
  money needs BILLING_CHARGING_ENABLED, live iyzico keys on the live host and the published KVKK
  notice (`charging_live`, `checkout_environment`); until then no checkout opens, except the
  sandbox rehearsal for listed test users, whose rows never change a plan.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from guardhub_api.auth.security import SessionClaims
from guardhub_api.billing import entitlements
from guardhub_api.billing.entitlements import PlanKey
from guardhub_api.billing.iyzico import IyzicoClient, IyzicoConfigError
from guardhub_api.common import audit
from guardhub_api.common.errors import NotFoundError, UnprocessableError
from guardhub_api.config import get_settings
from guardhub_api.db.models import (
    BillingPlan,
    IyzicoCatalog,
    Module,
    Project,
    Scan,
    ScanUsageDebit,
    Subscription,
    User,
)
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.findings.contract_gen import ACTIVE_CHECK_IDS
from guardhub_api.legal import published_kvkk
from guardhub_api.tenants import policy as tenant_policy

log = logging.getLogger(__name__)

CheckoutEnvironment = Literal["live", "sandbox"]


@dataclass(frozen=True, slots=True)
class Limits:
    plan: str
    rank: int
    max_sites: int
    scans_per_day: int
    concurrent_scans: int


async def _plan_row(session: AsyncSession, key: str) -> BillingPlan:
    row = await session.get(BillingPlan, key)
    if row is None:  # the catalogue is seeded; a missing plan falls back to free
        row = await session.get(BillingPlan, "free")
    assert row is not None
    return row


effective_plan = entitlements.effective_plan


async def limits_for(user_id: uuid.UUID) -> Limits:
    """The plan's limits, with the customer's own custom limits (docs/admin/tenants.md) in place
    of the plan's values where an admin set them."""
    async with db_session(DbContext.system()) as session:
        sub = (await session.execute(select(Subscription).where(Subscription.user_id == user_id))).scalar()
        plan = await _plan_row(session, effective_plan(sub, datetime.now(UTC)))
    custom = await tenant_policy.custom_limits(user_id)
    sites, per_day, concurrent = custom.merge(
        max_sites=plan.max_sites, scans_per_day=plan.scans_per_day, concurrent_scans=plan.concurrent_scans
    )
    return Limits(plan.key, plan.rank, sites, per_day, concurrent)


async def plan_rank_for_checks(session: AsyncSession) -> dict[str, int]:
    rows = await session.execute(select(BillingPlan.key, BillingPlan.rank))
    return {k: int(r) for k, r in rows.all()}


async def check_new_site(user_id: uuid.UUID, current_sites: int) -> None:
    limits = await limits_for(user_id)
    if current_sites >= limits.max_sites:
        raise UnprocessableError(
            "plan_limit_sites", "Your plan's website limit is reached.", {"limit": str(limits.max_sites)}
        )


async def manual_scans_since(session: AsyncSession, user_id: uuid.UUID, since: datetime) -> int:
    """Manual scans started since `since`, including those of sites the user has removed since
    (scan_usage_debits): removing a site never gives scans back."""
    scans = (
        await session.execute(
            select(func.count())
            .select_from(Scan)
            .where(Scan.user_id == user_id, Scan.trigger == "manual", Scan.created_at >= since)
        )
    ).scalar_one()
    debits = (
        await session.execute(
            select(func.count())
            .select_from(ScanUsageDebit)
            .where(ScanUsageDebit.user_id == user_id, ScanUsageDebit.scan_created_at >= since)
        )
    ).scalar_one()
    return int(scans) + int(debits)


async def check_manual_scan(session: AsyncSession, user_id: uuid.UUID) -> Limits:
    """Manual scans only (scheduled scans follow the schedule). Raises at a plan limit."""
    limits = await limits_for(user_id)
    today = await manual_scans_since(session, user_id, datetime.now(UTC) - timedelta(days=1))
    if today >= limits.scans_per_day:
        raise UnprocessableError(
            "plan_limit_scans_per_day",
            "Your plan's daily scan limit is reached.",
            {"limit": str(limits.scans_per_day)},
        )
    running = int(
        (
            await session.execute(
                select(func.count())
                .select_from(Scan)
                .where(Scan.user_id == user_id, Scan.status.in_(("queued", "running")))
            )
        ).scalar_one()
    )
    if running >= limits.concurrent_scans:
        raise UnprocessableError(
            "plan_limit_concurrency",
            "Wait for a running scan to finish.",
            {"limit": str(limits.concurrent_scans)},
        )
    return limits


# ---- the customer's view ----


class PlanView(BaseModel):
    key: str
    rank: int
    max_sites: int
    scans_per_day: int
    concurrent_scans: int
    trial_days: int
    public: bool
    scan_frequencies: list[str] = ["weekly", "daily"]


class ModuleCoverage(BaseModel):
    key: str
    name: str
    category: str
    included: bool  # the plan covers it (it runs when switched on and its own gates allow)
    active: bool  # an active test: also needs ownership proof and the active-testing locks
    min_plan: str


class BillingView(BaseModel):
    plan: str
    status: str
    trial_ends_at: datetime | None
    trial_available: bool
    limits: PlanView
    usage: dict[str, int]
    plans: list[PlanView]
    charging_live: bool
    checkout_plans: list[str]  # paid plans a checkout can start for (empty while none can open)
    checkout_test: bool = False  # the checkout is the sandbox rehearsal: it never changes the plan
    coverage: list[ModuleCoverage] = []  # the switched-on modules and whether this plan covers them


def _plan_view(p: BillingPlan) -> PlanView:
    return PlanView(
        key=p.key,
        rank=p.rank,
        max_sites=p.max_sites,
        scans_per_day=p.scans_per_day,
        concurrent_scans=p.concurrent_scans,
        trial_days=p.trial_days,
        public=p.public,
        scan_frequencies=list(p.scan_frequencies or ["weekly", "daily"]),
    )


def iyzico_configured() -> bool:
    s = get_settings()
    return bool(s.iyzico_api_key.get_secret_value() and s.iyzico_secret_key.get_secret_value())


def iyzico_live_host() -> bool | None:
    """True on iyzico's live host, False on the sandbox, None when not configured."""
    if not iyzico_configured():
        return None
    try:
        return not IyzicoClient.from_settings().is_sandbox
    except IyzicoConfigError:
        return None


def charging_live() -> bool:
    """Real money can be taken: the founder's switch AND live iyzico keys on the live host."""
    return bool(get_settings().billing_charging_enabled and iyzico_live_host())


def _sandbox_rehearsal_users() -> frozenset[str]:
    raw = get_settings().iyzico_sandbox_checkout_user_ids
    return frozenset(p.strip().lower() for p in raw.split(",") if p.strip())


def checkout_environment(user_id: uuid.UUID) -> CheckoutEnvironment | None:
    """Where this user's checkout would run, or None when none can open. Always needs the
    published KVKK notice. Live: charging is live. Sandbox: the sandbox host and the user is on the
    rehearsal list (IYZICO_SANDBOX_CHECKOUT_USER_IDS)."""
    if published_kvkk() is None:
        return None
    live = iyzico_live_host()
    if live is None:
        return None
    if live:
        return "live" if get_settings().billing_charging_enabled else None
    return "sandbox" if str(user_id).lower() in _sandbox_rehearsal_users() else None


async def catalog_plans(session: AsyncSession, environment: str) -> frozenset[str]:
    """Paid plans that have an iyzico pricing plan in this environment (ensure_catalog)."""
    rows = await session.execute(
        select(IyzicoCatalog.key).where(
            IyzicoCatalog.environment == environment, IyzicoCatalog.kind == "plan"
        )
    )
    return frozenset(str(k) for k in rows.scalars().all())


async def view(claims: SessionClaims) -> BillingView:
    now = datetime.now(UTC)
    async with db_session(DbContext.system()) as session:
        sub = (
            await session.execute(select(Subscription).where(Subscription.user_id == claims.user_id))
        ).scalar()
        plans = (await session.execute(select(BillingPlan).order_by(BillingPlan.rank))).scalars().all()
        current = await _plan_row(session, effective_plan(sub, now))
        sites = int(
            (
                await session.execute(
                    select(func.count()).select_from(Project).where(Project.user_id == claims.user_id)
                )
            ).scalar_one()
        )
        scans = await manual_scans_since(session, claims.user_id, now - timedelta(days=1))
        ent = await entitlements.for_user(session, claims.user_id)
        environment = checkout_environment(claims.user_id)
        sellable = await catalog_plans(session, environment) if environment else frozenset()
        modules = (
            (
                await session.execute(
                    select(Module)
                    .where(Module.enabled_global.is_(True), Module.maintenance.is_(False))
                    .order_by(Module.category, Module.key)
                )
            )
            .scalars()
            .all()
        )
    effective = await limits_for(claims.user_id)
    trial_available = not (sub and sub.trial_used) and any(
        p.public and p.trial_days > 0 and p.rank > 0 for p in plans
    )
    return BillingView(
        plan=current.key,
        status=sub.status if sub and effective_plan(sub, now) != "free" else "active",
        trial_ends_at=sub.trial_ends_at if sub and sub.status == "trialing" else None,
        trial_available=trial_available,
        limits=_plan_view(current).model_copy(
            update={
                "max_sites": effective.max_sites,
                "scans_per_day": effective.scans_per_day,
                "concurrent_scans": effective.concurrent_scans,
            }
        ),
        usage={"sites": sites, "scans_today": scans},
        plans=[_plan_view(p) for p in plans if p.public],
        charging_live=charging_live(),
        checkout_plans=[
            p.key
            for p in plans
            if p.public and p.rank > current.rank and p.key in entitlements.PAID_PLANS and p.key in sellable
        ],
        checkout_test=environment == "sandbox",
        coverage=[
            ModuleCoverage(
                key=m.key,
                name=m.name,
                category=m.category,
                included=ent.covers(m.key),
                active=m.key in ACTIVE_CHECK_IDS,
                min_plan=m.min_plan,
            )
            for m in modules
        ],
    )


# ---- the public price list (landing page, no session) ----


class PublicPlan(BaseModel):
    key: str
    max_sites: int
    scans_per_day: int
    concurrent_scans: int
    trial_days: int
    scan_frequencies: list[str]
    price: str | None  # monthly list price in `currency`; None = free
    modules: int  # switched-on modules this plan covers
    active_modules: int  # of those, active tests (consent + ownership proof still required)


class PublicPlans(BaseModel):
    currency: str
    charging_live: bool
    purchasable: list[str]  # plans a checkout can start for today (empty while charging is off)
    enabled_checks: list[str]  # modules switched on today (the rest are not offered yet)
    plans: list[PublicPlan]


async def public_plans(prices: dict[str, str]) -> PublicPlans:
    """What the landing page shows: the free plan and the plans a provider may sell, their
    limits, list prices (`prices`: plan -> monthly TRY price) and coverage of the modules that
    are switched on. Nothing about any account; `purchasable` is the checkout's own test, so a
    plan is shown as buyable only when a checkout for it would really open."""
    async with db_session(DbContext.system()) as session:
        plans = (await session.execute(select(BillingPlan).order_by(BillingPlan.rank))).scalars().all()
        tiers = {
            str(k): str(t)
            for k, t in (
                await session.execute(
                    select(Module.key, Module.min_plan).where(
                        Module.enabled_global.is_(True), Module.maintenance.is_(False)
                    )
                )
            ).all()
        }
        sellable = (
            await catalog_plans(session, "live")
            if charging_live() and published_kvkk() is not None
            else frozenset()
        )
    ranks = {p.key: p.rank for p in plans}
    out: list[PublicPlan] = []
    buyable: list[str] = []
    for p in plans:
        if p.key not in ("free", *entitlements.PAID_PLANS):
            continue
        if p.public and p.key in sellable:  # the checkout refuses a plan that is not public
            buyable.append(p.key)
        ent = entitlements.Entitlement(p.key, p.rank, (), ranks, tiers)
        covered = [k for k in tiers if ent.covers(k)]
        out.append(
            PublicPlan(
                key=p.key,
                max_sites=p.max_sites,
                scans_per_day=p.scans_per_day,
                concurrent_scans=p.concurrent_scans,
                trial_days=p.trial_days,
                scan_frequencies=list(p.scan_frequencies or ["weekly", "daily"]),
                price=prices.get(p.key),
                modules=len(covered),
                active_modules=sum(1 for k in covered if k in ACTIVE_CHECK_IDS),
            )
        )
    return PublicPlans(
        currency="TRY",
        charging_live=charging_live(),
        purchasable=buyable,
        enabled_checks=sorted(tiers),
        plans=out,
    )


async def start_trial(claims: SessionClaims, plan: str) -> BillingView:
    now = datetime.now(UTC)
    async with db_session(DbContext.system()) as session:  # subscriptions change only here (trigger)
        row = await session.get(BillingPlan, plan)
        if row is None or not row.public or row.trial_days <= 0 or row.rank == 0:
            raise UnprocessableError("trial_not_offered", "No trial is offered for this plan.")
        sub = (
            await session.execute(
                select(Subscription).where(Subscription.user_id == claims.user_id).with_for_update()
            )
        ).scalar()
        if sub is not None and (sub.trial_used or effective_plan(sub, now) != "free"):
            raise UnprocessableError("trial_used", "A trial was already used on this account.")
        if sub is None:
            sub = Subscription(user_id=claims.user_id)
            session.add(sub)
        sub.plan, sub.status, sub.trial_used = plan, "trialing", True
        sub.trial_ends_at, sub.updated_at = now + timedelta(days=row.trial_days), now
        await audit.record(
            session,
            actor=f"user:{claims.user_id}",
            action="billing.trial_started",
            target=str(claims.user_id),
            metadata={"plan": plan, "days": str(row.trial_days)},
        )
    return await view(claims)


async def end_expired_trials(now: datetime | None = None) -> int:
    now = now or datetime.now(UTC)
    async with db_session(DbContext.system()) as session:
        rows = (
            (
                await session.execute(
                    select(Subscription).where(
                        Subscription.status == "trialing", Subscription.trial_ends_at <= now
                    )
                )
            )
            .scalars()
            .all()
        )
        for sub in rows:
            previous = sub.plan
            sub.plan, sub.status, sub.updated_at = "free", "active", now
            await audit.record(
                session,
                actor="system:billing",
                action="billing.trial_ended",
                target=str(sub.user_id),
                metadata={"plan": previous},
            )
        return len(rows)


# ---- the admin's screen ----


class UpdatePlan(BaseModel):
    max_sites: int = Field(ge=1, le=1000)
    scans_per_day: int = Field(ge=1, le=10000)
    concurrent_scans: int = Field(ge=1, le=100)
    trial_days: int = Field(ge=0, le=90)
    public: bool
    # None keeps the plan's schedules (an older console sends none)
    scan_frequencies: list[Literal["weekly", "daily"]] | None = Field(
        default=None, min_length=1, max_length=2
    )


class AssignPlan(BaseModel):
    email: EmailStr
    plan: PlanKey
    reason: str = Field(min_length=3, max_length=200)


class TenantPlanRequest(BaseModel):
    plan: PlanKey
    reason: str = Field(min_length=3, max_length=200)


class AdminSubscription(BaseModel):
    user_id: uuid.UUID
    email: str
    plan: str
    effective_plan: str
    status: str
    trial_ends_at: datetime | None
    provider: str | None
    updated_at: datetime


class AdminBillingView(BaseModel):
    plans: list[PlanView]
    subscriptions: list[AdminSubscription]
    charging_enabled: bool
    provider: str  # always "iyzico"
    iyzico_configured: bool  # API + secret key set (shown only as configured / not set)
    iyzico_live_host: bool  # IYZICO_BASE_URL is the live host (sandbox until go-live)
    kvkk_published: bool  # the KVKK notice is published (no checkout opens without it)
    sandbox_rehearsal_users: int  # IYZICO_SANDBOX_CHECKOUT_USER_IDS entries
    charging_live: bool


def _ctx(claims: SessionClaims) -> DbContext:
    return DbContext(role="admin", user_id=claims.user_id)


async def admin_view(claims: SessionClaims) -> AdminBillingView:
    now = datetime.now(UTC)
    s = get_settings()
    async with db_session(_ctx(claims)) as session:
        plans = (await session.execute(select(BillingPlan).order_by(BillingPlan.rank))).scalars().all()
        subs = (
            await session.execute(
                select(Subscription, User.email)
                .join(User, User.id == Subscription.user_id)
                .order_by(Subscription.updated_at.desc())
                .limit(500)
            )
        ).all()
    return AdminBillingView(
        plans=[_plan_view(p) for p in plans],
        subscriptions=[
            AdminSubscription(
                user_id=sub.user_id,
                email=email,
                plan=sub.plan,
                effective_plan=effective_plan(sub, now),
                status=sub.status,
                trial_ends_at=sub.trial_ends_at,
                provider=sub.provider,
                updated_at=sub.updated_at,
            )
            for sub, email in subs
        ],
        charging_enabled=s.billing_charging_enabled,
        provider="iyzico",
        iyzico_configured=iyzico_configured(),
        iyzico_live_host=bool(iyzico_live_host()),
        kvkk_published=published_kvkk() is not None,
        sandbox_rehearsal_users=len(_sandbox_rehearsal_users()),
        charging_live=charging_live(),
    )


async def update_plan(claims: SessionClaims, key: str, body: UpdatePlan) -> PlanView:
    async with db_session(_ctx(claims)) as session:
        row = await session.get(BillingPlan, key, with_for_update=True)
        if row is None:
            raise NotFoundError("plan_not_found", "This plan does not exist.")
        if key == "free" and not body.public:
            raise UnprocessableError("free_plan_public", "The free plan stays public.")
        before = _plan_view(row).model_dump()
        row.max_sites, row.scans_per_day, row.concurrent_scans = (
            body.max_sites,
            body.scans_per_day,
            body.concurrent_scans,
        )
        row.trial_days, row.public = (0 if key == "free" else body.trial_days), body.public
        if body.scan_frequencies is not None:
            row.scan_frequencies = [f for f in entitlements.FREQUENCIES if f in body.scan_frequencies]
        if key == "internal_full" and row.public:
            raise UnprocessableError("internal_plan_private", "The internal plan is never public.")
        row.updated_by, row.updated_at = claims.user_id, datetime.now(UTC)
        after = _plan_view(row).model_dump()
        await audit.record(
            session,
            actor=f"admin:{claims.user_id}",
            action="billing.plan_changed",
            target=key,
            metadata={k: f"{before[k]} -> {after[k]}" for k in after if before[k] != after[k]},
        )
        return _plan_view(row)


async def assign_plan(claims: SessionClaims, body: AssignPlan) -> AdminSubscription:
    async with db_session(_ctx(claims)) as session:
        user = (await session.execute(select(User).where(User.email == str(body.email).lower()))).scalar()
        if user is None:
            raise NotFoundError("user_not_found", "User not found.")
        return await _assign(session, claims, user, body.plan, body.reason)


async def assign_plan_to(
    claims: SessionClaims, user_id: uuid.UUID, plan: str, reason: str
) -> AdminSubscription:
    async with db_session(_ctx(claims)) as session:
        user = await session.get(User, user_id)
        if user is None:
            raise NotFoundError("user_not_found", "User not found.")
        return await _assign(session, claims, user, plan, reason)


async def _assign(
    session: AsyncSession, claims: SessionClaims, user: User, plan: str, reason: str
) -> AdminSubscription:
    _previous, sub = await entitlements.set_plan(
        session,
        user_id=user.id,
        plan=plan,
        actor=f"admin:{claims.user_id}",
        source="manual",
        reason=reason,
    )
    now = datetime.now(UTC)
    return AdminSubscription(
        user_id=user.id,
        email=user.email,
        plan=sub.plan,
        effective_plan=effective_plan(sub, now),
        status=sub.status,
        trial_ends_at=None,
        provider=sub.provider,
        updated_at=sub.updated_at,
    )


async def apply_provider_plan(user_id: uuid.UUID, plan: str, provider: str) -> bool:
    """Where an ACTIVE provider subscription meets the account's plan (iyzico, after go-live).
    Inert while charging is off: returns False and changes nothing."""
    if not charging_live():
        return False
    async with db_session(DbContext.system()) as session:
        await entitlements.set_plan(
            session,
            user_id=user_id,
            plan=plan,
            actor=f"system:billing:{provider}",
            source="provider",
            reason="subscription active",
            provider=provider,
        )
    return True
