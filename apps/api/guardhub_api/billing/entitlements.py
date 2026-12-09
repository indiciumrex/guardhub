"""Plan entitlements: which modules and schedules an account's plan covers (migration 0046).

The plan lives in the account's subscription row (none = free). Two writers, one field:
- by hand: a super admin assigns a plan in the console (`plans.assign`), audited from -> to;
  works with charging off and with no payment provider at all;
- by a provider (later): an ACTIVE iyzico subscription sets the same field through
  `apply_provider_plan`, which refuses while charging is off.

A plan only narrows what runs. It never opens a safety gate: ownership verification (§9.2), the
active-testing locks, customer go-live and consent stay exactly as they are, on every plan.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal, get_args

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from guardhub_api.common import audit
from guardhub_api.common.errors import NotFoundError, UnprocessableError
from guardhub_api.db.models import BillingPlan, Module, Subscription, User
from guardhub_api.findings.contract_gen import ACTIVE_CHECK_IDS

PlanKey = Literal["free", "starter", "pro", "internal_full"]
PLAN_KEYS: tuple[str, ...] = get_args(PlanKey)
PAID_PLANS: tuple[str, ...] = ("starter", "pro")  # what a provider may sell; internal_full never
ACTIVE_MIN_PLAN = "pro"  # active checks need at least this plan, whatever a module row says
FREQUENCIES: tuple[str, ...] = ("weekly", "daily")


def required_rank(key: str, min_plan: str, ranks: dict[str, int]) -> int:
    """The lowest plan rank a module needs: its own tier, and never below pro for active checks."""
    rank = ranks.get(min_plan, 0)
    if key in ACTIVE_CHECK_IDS:
        rank = max(rank, ranks.get(ACTIVE_MIN_PLAN, 2))
    return rank


def effective_plan(sub: Subscription | None, now: datetime) -> str:
    if sub is None:
        return "free"
    if sub.status == "trialing":
        return sub.plan if sub.trial_ends_at and sub.trial_ends_at > now else "free"
    if sub.status in ("active", "past_due"):
        return sub.plan
    return "free"


@dataclass(frozen=True, slots=True)
class Entitlement:
    plan: str
    rank: int
    scan_frequencies: tuple[str, ...]
    ranks: dict[str, int]
    tiers: dict[str, str]  # module key -> min_plan

    def covers(self, key: str) -> bool:
        return required_rank(key, self.tiers.get(key, "starter"), self.ranks) <= self.rank

    def allowed(self, checks: list[str]) -> list[str]:
        return [c for c in checks if self.covers(c)]

    def frequency(self, wanted: str) -> str:
        """The cadence a schedule runs at: the one asked for when the plan allows it, otherwise
        the plan's slowest (a free account's daily schedule runs weekly). 'off' stays off."""
        if wanted == "off" or wanted in self.scan_frequencies:
            return wanted
        return self.scan_frequencies[0] if self.scan_frequencies else "weekly"


async def _plan_row(session: AsyncSession, key: str) -> BillingPlan:
    row = await session.get(BillingPlan, key)
    if row is None:
        row = await session.get(BillingPlan, "free")
    assert row is not None
    return row


async def for_user(session: AsyncSession, user_id: uuid.UUID) -> Entitlement:
    sub = (await session.execute(select(Subscription).where(Subscription.user_id == user_id))).scalar()
    plan = await _plan_row(session, effective_plan(sub, datetime.now(UTC)))
    ranks = {k: int(r) for k, r in (await session.execute(select(BillingPlan.key, BillingPlan.rank))).all()}
    tiers = {k: str(t) for k, t in (await session.execute(select(Module.key, Module.min_plan))).all()}
    freqs = tuple(f for f in FREQUENCIES if f in (plan.scan_frequencies or ()))
    return Entitlement(plan.key, plan.rank, freqs or ("weekly",), ranks, tiers)


async def set_plan(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    plan: str,
    actor: str,
    source: Literal["manual", "provider"],
    reason: str,
    provider: str | None = None,
) -> tuple[str, Subscription]:
    """The single writer of an account's plan. Audited as billing.plan_assigned (who: actor, when:
    the audit row's time, from -> to). Needs an admin or system session (the guard trigger)."""
    if plan not in PLAN_KEYS:
        raise UnprocessableError("invalid_plan", "Unknown plan.")
    if source == "provider" and plan not in PAID_PLANS:
        raise UnprocessableError("invalid_plan", "A provider can only set a paid plan.")
    if await session.get(User, user_id) is None:
        raise NotFoundError("user_not_found", "User not found.")
    now = datetime.now(UTC)
    sub = (
        await session.execute(select(Subscription).where(Subscription.user_id == user_id).with_for_update())
    ).scalar()
    if sub is None:
        sub = Subscription(user_id=user_id)
        session.add(sub)
    previous = effective_plan(sub, now) if sub.plan else "free"
    sub.plan, sub.status, sub.trial_ends_at, sub.updated_at = plan, "active", None, now
    sub.provider = provider if source == "provider" else (sub.provider or "manual")
    await session.flush()
    await audit.record(
        session,
        actor=actor,
        action="billing.plan_assigned",
        target=str(user_id),
        metadata={"from": previous, "to": plan, "source": source, "reason": reason[:200]},
    )
    return previous, sub
