"""Customer (tenant) management (docs/admin/tenants.md, migration 0032).

A tenant is one customer account (`users.role = 'user'`): GuardHub has no organisation table,
so one account is one tenant.

Data boundary: every route here returns metadata and aggregates only (counts, dates, plan,
statuses). Never finding content, evidence, request or response data: reaching a customer's
content is a separate, controlled path (support access, a following change).

Permissions (auth/rbac.py): `tenants.view` to read, `tenants.manage` to change. Suspending,
archiving and lifting either are critical actions (step-up code + reason + approval,
admin/approvals.py). Every change is written to the append-only audit log.

Customer accounts are created by a one-time set-password link (`ghc_` + 32 random bytes, only
its keyed hash stored, 72 h, shown once to the admin): "invite" creates the account when the
link is used; "direct" creates it now with no usable password. Admins never choose or see a
customer's password.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, Field
from redis.exceptions import RedisError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from guardhub_api.admin import approvals
from guardhub_api.auth import password_reset, rbac, sessions, stepup
from guardhub_api.auth.security import SessionClaims, hash_password, password_problem
from guardhub_api.billing import entitlements
from guardhub_api.billing import service as billing
from guardhub_api.common import audit, ratelimit
from guardhub_api.common.crypto import keyed_hash, random_token
from guardhub_api.common.errors import (
    ConflictError,
    NotFoundError,
    ServiceUnavailableError,
    UnprocessableError,
)
from guardhub_api.common.redis import get_redis
from guardhub_api.common.request_meta import DEFAULT_LOCALE, client_ip, match_locale
from guardhub_api.config import get_settings
from guardhub_api.db.models import (
    ApiKey,
    AuditLog,
    BillingPlan,
    CustomerInvite,
    Finding,
    Module,
    Project,
    Scan,
    Subscription,
    TenantLimits,
    TenantModuleOverride,
    TenantProfile,
    User,
)
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.findings.contract_gen import CHECK_IDS, REPO_CHECK_IDS, SITE_CHECK_IDS
from guardhub_api.jobs import client as jobs
from guardhub_api.modules import accuracy
from guardhub_api.tenants import exports
from guardhub_api.tenants import policy as tenant_policy

router = APIRouter(prefix="/admin/customers", tags=["admin"])
invite_router = APIRouter(prefix="/auth/customer-invite", tags=["auth"])

INVITE_HOURS = 72
TOKEN_PREFIX = "ghc"  # noqa: S105 - a token prefix, not a secret
# Never a valid argon2 hash: verify_password() is False for it, so the account has no password
# until its owner sets one through the one-time link.
UNUSABLE_PASSWORD = "!unset:customer-invite"  # noqa: S105 - deliberately not a hash
SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
Status = Literal["active", "suspended", "archived", "disabled"]


def _ctx(claims: SessionClaims) -> DbContext:
    return DbContext(role="admin", user_id=claims.user_id)


def _actor(claims: SessionClaims) -> str:
    return f"admin:{claims.user_id}"


def _hash(token: str) -> str:
    return keyed_hash(get_settings().hash_pepper.get_secret_value(), token)


def tenant_status(user: User, profile: TenantProfile | None) -> Status:
    """archived > suspended > disabled (a plain disable from Users) > active."""
    if profile is not None and profile.archived_at is not None:
        return "archived"
    if profile is not None and profile.suspended_at is not None:
        return "suspended"
    if user.disabled_at is not None:
        return "disabled"
    return "active"


async def _customer(session: AsyncSession, user_id: uuid.UUID, *, lock: bool = False) -> User:
    user = await session.get(User, user_id, with_for_update=lock)
    if user is None or user.role != "user":
        raise NotFoundError("customer_not_found", "Customer not found.")
    return user


async def _existing(claims: SessionClaims, user_id: uuid.UUID) -> User:
    async with db_session(_ctx(claims)) as session:
        return await _customer(session, user_id)


async def _record(claims: SessionClaims, action: str, user_id: uuid.UUID, meta: dict[str, str]) -> None:
    async with db_session(_ctx(claims)) as session:
        await audit.record(session, actor=_actor(claims), action=action, target=str(user_id), metadata=meta)


# ---- aggregates (counts only, never content) ----


async def _counts_by_user(
    session: AsyncSession, ids: list[uuid.UUID], now: datetime
) -> dict[str, dict[str, Any]]:
    """Per customer: sites, scans (30 days), last scan time and open findings (latest completed
    scan of each project)."""
    out: dict[str, dict[str, Any]] = {}
    if not ids:
        return out
    sites = await session.execute(
        select(Project.user_id, func.count()).where(Project.user_id.in_(ids)).group_by(Project.user_id)
    )
    scans = await session.execute(
        select(Scan.user_id, func.count())
        .where(Scan.user_id.in_(ids), Scan.created_at >= now - timedelta(days=30))
        .group_by(Scan.user_id)
    )
    last = await session.execute(
        select(Scan.user_id, func.max(Scan.created_at)).where(Scan.user_id.in_(ids)).group_by(Scan.user_id)
    )
    latest = (
        select(Scan.id.label("id"), Scan.user_id.label("user_id"))
        .where(Scan.user_id.in_(ids), Scan.status == "done", Scan.project_id.is_not(None))
        .distinct(Scan.project_id)
        .order_by(Scan.project_id, Scan.created_at.desc())
        .subquery()
    )
    open_findings = await session.execute(
        select(latest.c.user_id, func.count())
        .select_from(Finding)
        .join(latest, latest.c.id == Finding.scan_id)
        .where(Finding.status == "open")
        .group_by(latest.c.user_id)
    )
    for name, rows in (("sites", sites), ("scans_30d", scans), ("last_scan", last), ("open", open_findings)):
        for uid, value in rows.all():
            out.setdefault(str(uid), {})[name] = value
    return out


async def _severity_counts(session: AsyncSession, user_id: uuid.UUID) -> dict[str, int]:
    latest = (
        select(Scan.id.label("id"))
        .where(Scan.user_id == user_id, Scan.status == "done", Scan.project_id.is_not(None))
        .distinct(Scan.project_id)
        .order_by(Scan.project_id, Scan.created_at.desc())
        .subquery()
    )
    rows = await session.execute(
        select(Finding.severity, func.count())
        .join(latest, latest.c.id == Finding.scan_id)
        .where(Finding.status == "open")
        .group_by(Finding.severity)
    )
    found = {str(k): int(v) for k, v in rows.all()}
    return {s: found.get(s, 0) for s in SEVERITIES}


def _latest(*values: datetime | None) -> datetime | None:
    present = [v for v in values if v is not None]
    return max(present) if present else None


# ---- list ----


class CustomerRow(BaseModel):
    id: uuid.UUID
    email: str
    display_name: str | None
    company: str | None
    created_at: datetime
    last_login_at: datetime | None
    last_activity_at: datetime | None
    plan: str
    sites: int
    scans_30d: int
    open_findings: int
    status: Status


@router.get("")
async def list_customers(
    claims: rbac.TenantsView,
    archived: Annotated[bool, Query()] = False,
    limit: Annotated[int, Query(ge=1, le=1000)] = 500,
) -> list[CustomerRow]:
    """Customers, newest first. Archived customers are hidden unless `archived=true` (then only
    they are listed)."""
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        stmt = (
            select(User, TenantProfile)
            .outerjoin(TenantProfile, TenantProfile.user_id == User.id)
            .where(User.role == "user")
        )
        stmt = stmt.where(
            TenantProfile.archived_at.is_not(None) if archived else TenantProfile.archived_at.is_(None)
        )
        rows = (await session.execute(stmt.order_by(User.created_at.desc()).limit(limit))).all()
        ids = [u.id for u, _ in rows]
        counts = await _counts_by_user(session, ids, now)
        subs = (
            {
                s.user_id: s
                for s in (
                    await session.execute(select(Subscription).where(Subscription.user_id.in_(ids)))
                ).scalars()
            }
            if ids
            else {}
        )
    out: list[CustomerRow] = []
    for user, profile in rows:
        c = counts.get(str(user.id), {})
        out.append(
            CustomerRow(
                id=user.id,
                email=user.email,
                display_name=user.display_name,
                company=profile.company if profile else None,
                created_at=user.created_at,
                last_login_at=user.last_login_at,
                last_activity_at=_latest(user.last_login_at, c.get("last_scan")),
                plan=billing.effective_plan(subs.get(user.id), now),
                sites=int(c.get("sites", 0)),
                scans_30d=int(c.get("scans_30d", 0)),
                open_findings=int(c.get("open", 0)),
                status=tenant_status(user, profile),
            )
        )
    return out


# ---- detail ----


class LimitSet(BaseModel):
    max_sites: int
    scans_per_day: int
    concurrent_scans: int


class CustomLimitSet(BaseModel):
    max_sites: int | None = Field(default=None, ge=0, le=1000)
    scans_per_day: int | None = Field(default=None, ge=0, le=10000)
    concurrent_scans: int | None = Field(default=None, ge=0, le=100)


class UsageView(BaseModel):
    plan: str
    plan_limits: LimitSet
    custom: CustomLimitSet
    effective: LimitSet
    used: LimitSet  # sites, manual scans in the last 24 h, queued or running scans
    remaining: LimitSet


class CustomerInviteView(BaseModel):
    id: uuid.UUID
    email: str
    mode: Literal["invite", "direct"]
    user_id: uuid.UUID | None
    created_at: datetime
    expires_at: datetime
    status: Literal["pending", "accepted", "expired", "revoked"]


class CustomerDetail(BaseModel):
    id: uuid.UUID
    email: str
    display_name: str | None
    company: str | None
    admin_note: str | None  # admin-only: never shown to the customer
    locale: str
    created_at: datetime
    last_login_at: datetime | None
    last_activity_at: datetime | None
    status: Status
    suspended_at: datetime | None
    suspended_reason: str | None
    archived_at: datetime | None
    archived_reason: str | None
    two_factor: bool
    password_set: bool
    plan: str
    subscription_status: str
    trial_ends_at: datetime | None
    sites: int
    scans_total: int
    scans_30d: int
    open_findings: int
    findings_by_severity: dict[str, int]
    usage: UsageView
    invite: CustomerInviteView | None


def _invite_view(i: CustomerInvite, now: datetime) -> CustomerInviteView:
    status: Literal["pending", "accepted", "expired", "revoked"] = (
        "accepted"
        if i.accepted_at
        else "revoked"
        if i.revoked_at
        else "expired"
        if i.expires_at <= now
        else "pending"
    )
    return CustomerInviteView(
        id=i.id,
        email=i.email,
        mode=i.mode,
        user_id=i.user_id,
        created_at=i.created_at,
        expires_at=i.expires_at,
        status=status,
    )


async def _usage(
    session: AsyncSession, user_id: uuid.UUID, sub: Subscription | None, now: datetime
) -> UsageView:
    plan_key = billing.effective_plan(sub, now)
    plan = await session.get(BillingPlan, plan_key) or await session.get(BillingPlan, "free")
    assert plan is not None
    row = await session.get(TenantLimits, user_id)
    custom = tenant_policy.CustomLimits(
        row.max_sites if row else None,
        row.scans_per_day if row else None,
        row.concurrent_scans if row else None,
    )
    sites, per_day, concurrent = custom.merge(
        max_sites=plan.max_sites, scans_per_day=plan.scans_per_day, concurrent_scans=plan.concurrent_scans
    )

    async def count(stmt: object) -> int:
        return int((await session.execute(stmt)).scalar_one())  # type: ignore[call-overload]

    used_sites = await count(select(func.count()).select_from(Project).where(Project.user_id == user_id))
    used_today = await billing.manual_scans_since(session, user_id, now - timedelta(days=1))
    running = await count(
        select(func.count())
        .select_from(Scan)
        .where(Scan.user_id == user_id, Scan.status.in_(("queued", "running")))
    )
    return UsageView(
        plan=plan.key,
        plan_limits=LimitSet(
            max_sites=plan.max_sites, scans_per_day=plan.scans_per_day, concurrent_scans=plan.concurrent_scans
        ),
        custom=CustomLimitSet(
            max_sites=custom.max_sites,
            scans_per_day=custom.scans_per_day,
            concurrent_scans=custom.concurrent_scans,
        ),
        effective=LimitSet(max_sites=sites, scans_per_day=per_day, concurrent_scans=concurrent),
        used=LimitSet(max_sites=used_sites, scans_per_day=used_today, concurrent_scans=running),
        remaining=LimitSet(
            max_sites=max(0, sites - used_sites),
            scans_per_day=max(0, per_day - used_today),
            concurrent_scans=max(0, concurrent - running),
        ),
    )


@router.get("/invites")
async def list_invites(claims: rbac.TenantsView) -> list[CustomerInviteView]:
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        rows = (
            await session.execute(select(CustomerInvite).order_by(CustomerInvite.created_at.desc()).limit(50))
        ).scalars()
        return [_invite_view(i, now) for i in rows.all()]


@router.get("/{user_id}")
async def get_customer(user_id: uuid.UUID, claims: rbac.TenantsView) -> CustomerDetail:
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        user = await _customer(session, user_id)
        profile = await session.get(TenantProfile, user_id)
        sub = (await session.execute(select(Subscription).where(Subscription.user_id == user_id))).scalar()
        counts = (await _counts_by_user(session, [user_id], now)).get(str(user_id), {})
        total = int(
            (
                await session.execute(select(func.count()).select_from(Scan).where(Scan.user_id == user_id))
            ).scalar_one()
        )
        severities = await _severity_counts(session, user_id)
        usage = await _usage(session, user_id, sub, now)
        invite = (
            await session.execute(
                select(CustomerInvite)
                .where(CustomerInvite.user_id == user_id)
                .order_by(CustomerInvite.created_at.desc())
                .limit(1)
            )
        ).scalar()
    effective = billing.effective_plan(sub, now)
    return CustomerDetail(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        company=profile.company if profile else None,
        admin_note=profile.admin_note if profile else None,
        locale=user.locale,
        created_at=user.created_at,
        last_login_at=user.last_login_at,
        last_activity_at=_latest(user.last_login_at, counts.get("last_scan")),
        status=tenant_status(user, profile),
        suspended_at=profile.suspended_at if profile else None,
        suspended_reason=profile.suspended_reason if profile else None,
        archived_at=profile.archived_at if profile else None,
        archived_reason=profile.archived_reason if profile else None,
        two_factor=user.totp_enabled,
        password_set=user.password_hash != UNUSABLE_PASSWORD,
        plan=effective,
        subscription_status=sub.status if sub and effective != "free" else "active",
        trial_ends_at=sub.trial_ends_at if sub and sub.status == "trialing" else None,
        sites=int(counts.get("sites", 0)),
        scans_total=total,
        scans_30d=int(counts.get("scans_30d", 0)),
        open_findings=int(counts.get("open", 0)),
        findings_by_severity=severities,
        usage=usage,
        invite=_invite_view(invite, now) if invite else None,
    )


@router.put("/{user_id}/plan")
async def assign_customer_plan(
    user_id: uuid.UUID, body: billing.TenantPlanRequest, claims: rbac.PlansAssign
) -> billing.AdminSubscription:
    """Assign or change the customer's plan by hand (super admin only, audited from -> to). Works
    with charging off; the plan decides the module tier and schedules, never a safety gate."""
    async with db_session(_ctx(claims)) as session:
        await _customer(session, user_id)  # customers only here; 404 otherwise
    return await billing.assign_plan_to(claims, user_id, body.plan, body.reason)


# ---- create (invite or direct) ----


class CreateCustomerRequest(BaseModel):
    email: EmailStr
    mode: Literal["invite", "direct"]
    display_name: str | None = Field(default=None, max_length=80)
    company: str | None = Field(default=None, max_length=120)
    locale: str | None = Field(default=None, max_length=10)


class CreatedCustomer(BaseModel):
    customer_id: uuid.UUID | None  # None for "invite": the account exists once the link is used
    invite: CustomerInviteView
    link: str  # shown once; only its keyed hash is stored


def _clean(text: str | None) -> str | None:
    if text is None:
        return None
    value = " ".join(text.split())
    if any(not ch.isprintable() for ch in value):
        raise UnprocessableError("invalid_text", "The text contains characters that are not allowed.")
    return value or None


def _link(token: str) -> str:
    return f"{get_settings().public_base_url.rstrip('/')}/account/customer-invite?token={token}"


async def _new_invite(
    session: AsyncSession, *, email: str, mode: str, user_id: uuid.UUID | None, by: uuid.UUID, now: datetime
) -> tuple[CustomerInvite, str]:
    """A fresh link; any earlier pending link for the same e-mail stops working."""
    pending = (
        await session.execute(
            select(CustomerInvite).where(
                CustomerInvite.email == email,
                CustomerInvite.accepted_at.is_(None),
                CustomerInvite.revoked_at.is_(None),
            )
        )
    ).scalars()
    for old in pending.all():
        old.revoked_at = now
    token = random_token(TOKEN_PREFIX, 32)
    invite = CustomerInvite(
        email=email,
        mode=mode,
        user_id=user_id,
        token_hash=_hash(token),
        invited_by=by,
        created_at=now,
        expires_at=now + timedelta(hours=INVITE_HOURS),
    )
    session.add(invite)
    await session.flush()
    return invite, token


@router.post("", status_code=201)
async def create_customer(body: CreateCustomerRequest, claims: rbac.TenantsManage) -> CreatedCustomer:
    email = str(body.email).lower()
    display_name, company = _clean(body.display_name), _clean(body.company)
    locale = match_locale(body.locale) or DEFAULT_LOCALE
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        if (await session.execute(select(User.id).where(User.email == email))).scalar() is not None:
            raise ConflictError("email_taken", "An account with this email already exists.")
        user_id: uuid.UUID | None = None
        if body.mode == "direct":
            user = User(
                email=email,
                password_hash=UNUSABLE_PASSWORD,
                role="user",
                locale=locale,
                display_name=display_name,
            )
            session.add(user)
            await session.flush()
            user_id = user.id
            if company:
                session.add(
                    TenantProfile(user_id=user_id, company=company, updated_by=claims.user_id, updated_at=now)
                )
            await audit.record(
                session,
                actor=_actor(claims),
                action="tenant.created",
                target=str(user_id),
                metadata={"mode": "direct", "email": email},
            )
        invite, token = await _new_invite(
            session, email=email, mode=body.mode, user_id=user_id, by=claims.user_id, now=now
        )
        await audit.record(
            session,
            actor=_actor(claims),
            action="tenant.invited",
            target=str(user_id) if user_id else email,
            metadata={"mode": body.mode, "email": email, "invite": str(invite.id)},
        )
        view = _invite_view(invite, now)
    return CreatedCustomer(customer_id=user_id, invite=view, link=_link(token))


@router.post("/{user_id}/set-password-link", status_code=201)
async def new_set_password_link(user_id: uuid.UUID, claims: rbac.TenantsManage) -> CreatedCustomer:
    """A new one-time link for a directly created customer who has not set a password yet."""
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        user = await _customer(session, user_id)
        if user.password_hash != UNUSABLE_PASSWORD:
            raise ConflictError("password_already_set", "This customer already set a password.")
        invite, token = await _new_invite(
            session, email=user.email, mode="direct", user_id=user_id, by=claims.user_id, now=now
        )
        await audit.record(
            session,
            actor=_actor(claims),
            action="tenant.invited",
            target=str(user_id),
            metadata={"mode": "direct", "email": user.email, "invite": str(invite.id), "renewed": "true"},
        )
        view = _invite_view(invite, now)
    return CreatedCustomer(customer_id=user_id, invite=view, link=_link(token))


@router.post("/invites/{invite_id}/revoke")
async def revoke_invite(invite_id: uuid.UUID, claims: rbac.TenantsManage) -> CustomerInviteView:
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        invite = await session.get(CustomerInvite, invite_id, with_for_update=True)
        if invite is None:
            raise NotFoundError("invite_not_found", "This invitation does not exist.")
        if invite.accepted_at is None and invite.revoked_at is None:
            invite.revoked_at = now
            await audit.record(
                session,
                actor=_actor(claims),
                action="tenant.invite_revoked",
                target=str(invite.user_id) if invite.user_id else invite.email,
                metadata={"invite": str(invite.id)},
            )
        return _invite_view(invite, now)


# ---- edit ----


class UpdateCustomerRequest(BaseModel):
    display_name: str | None = Field(default=None, max_length=80)
    company: str | None = Field(default=None, max_length=120)
    admin_note: str | None = Field(default=None, max_length=2000)


class CustomerUpdated(BaseModel):
    id: uuid.UUID
    display_name: str | None
    company: str | None
    admin_note: str | None


@router.patch("/{user_id}")
async def update_customer(
    user_id: uuid.UUID, body: UpdateCustomerRequest, claims: rbac.TenantsManage
) -> CustomerUpdated:
    """Only the fields sent are changed. The note is internal: never shown to the customer."""
    sent = body.model_fields_set
    now = datetime.now(UTC)
    changed: list[str] = []
    async with db_session(_ctx(claims)) as session:
        user = await _customer(session, user_id, lock=True)
        profile = await session.get(TenantProfile, user_id, with_for_update=True)
        if profile is None and ({"company", "admin_note"} & sent):
            profile = TenantProfile(user_id=user_id)
            session.add(profile)
        if "display_name" in sent:
            value = _clean(body.display_name)
            if value != user.display_name:
                user.display_name = value
                changed.append("display_name")
        if "company" in sent and profile is not None:
            value = _clean(body.company)
            if value != profile.company:
                profile.company = value
                changed.append("company")
        if "admin_note" in sent and profile is not None:
            note = (body.admin_note or "").strip() or None
            if note is not None and any(not (ch.isprintable() or ch in "\n\t") for ch in note):
                raise UnprocessableError("invalid_text", "The text contains characters that are not allowed.")
            if note != profile.admin_note:
                profile.admin_note = note
                changed.append("admin_note")
        if profile is not None and changed:
            profile.updated_by, profile.updated_at = claims.user_id, now
        if changed:
            await audit.record(
                session,
                actor=_actor(claims),
                action="tenant.updated",
                target=str(user_id),
                metadata={"fields": ",".join(changed)},  # never the note's text
            )
        await session.flush()
        return CustomerUpdated(
            id=user_id,
            display_name=user.display_name,
            company=profile.company if profile else None,
            admin_note=profile.admin_note if profile else None,
        )


# ---- suspend / archive (critical actions) ----


class HoldRequest(BaseModel):
    reason: str = Field(default="", max_length=200)
    code: Annotated[str | None, Field(pattern=stepup.CODE_PATTERN)] = None


class TenantState(BaseModel):
    id: uuid.UUID
    status: Status
    suspended_at: datetime | None
    archived_at: datetime | None
    sessions_ended: int = 0


Hold = Literal["suspend", "archive"]


async def _place_hold(e: approvals.Execution, kind: Hold) -> TenantState:
    user_id = uuid.UUID(e.target)
    now = datetime.now(UTC)
    async with db_session(e.ctx) as session:
        user = await _customer(session, user_id, lock=True)
        profile = await session.get(TenantProfile, user_id, with_for_update=True)
        if profile is None:
            profile = TenantProfile(user_id=user_id)
            session.add(profile)
        newly = False
        if kind == "suspend" and profile.suspended_at is None:
            profile.suspended_at, profile.suspended_by = now, e.requested_by
            profile.suspended_reason, newly = e.reason[:200], True
        if kind == "archive" and profile.archived_at is None:
            profile.archived_at, profile.archived_by = now, e.requested_by
            profile.archived_reason, newly = e.reason[:200], True
        if user.disabled_at is None:  # the existing disable: sign-in, API keys and schedules stop
            user.disabled_at, user.disabled_by = now, e.requested_by
            profile.holds_disable = True
        profile.updated_by, profile.updated_at = e.approved_by, now
        if newly:
            await audit.record(
                session,
                actor=e.actor,
                action="tenant.suspended" if kind == "suspend" else "tenant.archived",
                target=str(user_id),
                metadata=e.audit_meta(),
            )
        state = TenantState(
            id=user_id,
            status=tenant_status(user, profile),
            suspended_at=profile.suspended_at,
            archived_at=profile.archived_at,
        )
    ended = await sessions.end(get_redis(), user_id)
    return state.model_copy(update={"sessions_ended": ended})


async def _lift_hold(e: approvals.Execution, kind: Hold) -> TenantState:
    user_id = uuid.UUID(e.target)
    now = datetime.now(UTC)
    async with db_session(e.ctx) as session:
        user = await _customer(session, user_id, lock=True)
        profile = await session.get(TenantProfile, user_id, with_for_update=True)
        lifted = False
        if profile is not None:
            if kind == "suspend" and profile.suspended_at is not None:
                profile.suspended_at = profile.suspended_by = profile.suspended_reason = None
                lifted = True
            if kind == "archive" and profile.archived_at is not None:
                profile.archived_at = profile.archived_by = profile.archived_reason = None
                lifted = True
            still_held = profile.suspended_at is not None or profile.archived_at is not None
            if not still_held and profile.holds_disable:  # never undoes an earlier plain disable
                user.disabled_at, user.disabled_by = None, None
                profile.holds_disable = False
            profile.updated_by, profile.updated_at = e.approved_by, now
        if lifted:
            await audit.record(
                session,
                actor=e.actor,
                action="tenant.unsuspended" if kind == "suspend" else "tenant.unarchived",
                target=str(user_id),
                metadata=e.audit_meta(),
            )
        return TenantState(
            id=user_id,
            status=tenant_status(user, profile),
            suspended_at=profile.suspended_at if profile else None,
            archived_at=profile.archived_at if profile else None,
        )


@approvals.executor("tenant.suspend")
async def _approved_suspend(e: approvals.Execution) -> TenantState:
    return await _place_hold(e, "suspend")


@approvals.executor("tenant.archive")
async def _approved_archive(e: approvals.Execution) -> TenantState:
    return await _place_hold(e, "archive")


@approvals.executor("tenant.unsuspend")
async def _approved_unsuspend(e: approvals.Execution) -> TenantState:
    return await _lift_hold(e, "suspend")


@approvals.executor("tenant.unarchive")
async def _approved_unarchive(e: approvals.Execution) -> TenantState:
    return await _lift_hold(e, "archive")


_STATE_CONFLICT = {
    "tenant.suspend": "already_suspended",
    "tenant.unsuspend": "not_suspended",
    "tenant.archive": "already_archived",
    "tenant.unarchive": "not_archived",
}


def state_conflict(action: str, *, held: bool, want: bool) -> str | None:
    """`want`: whether the hold must already be in place (True for lifting it). The conflict code
    when it is not, else None."""
    return None if held == want else _STATE_CONFLICT[action]


async def _critical(
    claims: SessionClaims, user_id: uuid.UUID, body: HoldRequest, action: str, *, want: bool, field: str
) -> TenantState | JSONResponse:
    # validation first, then the state: a bad request never reads as a conflict
    if len(body.reason.strip()) < 3:
        raise UnprocessableError("reason_required", "Give a reason (at least 3 characters).")
    async with db_session(_ctx(claims)) as session:
        await _customer(session, user_id)
        profile = await session.get(TenantProfile, user_id)
        held = profile is not None and getattr(profile, field) is not None
    conflict = state_conflict(action, held=held, want=want)
    if conflict:
        raise ConflictError(conflict, "The customer is not in the state this action needs.")
    result = await approvals.run(
        claims, action=action, target=str(user_id), reason=body.reason, code=body.code
    )
    return result if isinstance(result, JSONResponse) else TenantState.model_validate(result)


@router.post("/{user_id}/suspend", response_model=None)
async def suspend(
    user_id: uuid.UUID, body: HoldRequest, claims: rbac.TenantsManage
) -> TenantState | JSONResponse:
    """Critical: ends every session, refuses sign-in, stops API keys and holds schedules."""
    return await _critical(claims, user_id, body, "tenant.suspend", want=False, field="suspended_at")


@router.post("/{user_id}/unsuspend", response_model=None)
async def unsuspend(
    user_id: uuid.UUID, body: HoldRequest, claims: rbac.TenantsManage
) -> TenantState | JSONResponse:
    return await _critical(claims, user_id, body, "tenant.unsuspend", want=True, field="suspended_at")


@router.post("/{user_id}/archive", response_model=None)
async def archive(
    user_id: uuid.UUID, body: HoldRequest, claims: rbac.TenantsManage
) -> TenantState | JSONResponse:
    """Critical, soft: hidden from the default list, sign-in refused, schedules held, data kept."""
    return await _critical(claims, user_id, body, "tenant.archive", want=False, field="archived_at")


@router.post("/{user_id}/unarchive", response_model=None)
async def unarchive(
    user_id: uuid.UUID, body: HoldRequest, claims: rbac.TenantsManage
) -> TenantState | JSONResponse:
    return await _critical(claims, user_id, body, "tenant.unarchive", want=True, field="archived_at")


# ---- modules ----


class ModuleOverrideRow(BaseModel):
    key: str
    name: str
    category: str
    is_check: bool
    is_active: bool  # active_* modules follow the active-testing gates; no override applies
    enabled_global: bool
    maintenance: bool
    min_plan: str
    override: bool | None
    override_set_at: datetime | None
    can_enable: bool  # an ON override would be accepted now (gate met, not active)
    effective: bool  # it would run in this customer's next passive scan


class OverrideRequest(BaseModel):
    enabled: bool | None  # None: remove the override (follow the global switch and the plan)


async def _module_rows(session: AsyncSession, user_id: uuid.UUID, now: datetime) -> list[ModuleOverrideRow]:
    modules = (await session.execute(select(Module).order_by(Module.key))).scalars().all()
    overrides = {
        o.module_key: o
        for o in (
            await session.execute(select(TenantModuleOverride).where(TenantModuleOverride.user_id == user_id))
        ).scalars()
    }
    ent = await entitlements.for_user(session, user_id)
    selected = [m.key for m in modules if m.enabled_global and not m.maintenance and ent.covers(m.key)]
    usable = {m.key for m in modules if not m.maintenance}
    ordered = [*SITE_CHECK_IDS, *REPO_CHECK_IDS]
    effective = set(
        tenant_policy.apply_overrides(
            ordered,
            [c for c in selected if c in ordered],
            {k: o.enabled for k, o in overrides.items()},
            lambda k: k in usable and accuracy.may_enable(k),
        )
    )
    rows: list[ModuleOverrideRow] = []
    for m in modules:
        o = overrides.get(m.key)
        rows.append(
            ModuleOverrideRow(
                key=m.key,
                name=m.name,
                category=m.category,
                is_check=m.key in CHECK_IDS,
                is_active=tenant_policy.is_active_module(m.key),
                enabled_global=m.enabled_global,
                maintenance=m.maintenance,
                min_plan=m.min_plan,
                override=o.enabled if o else None,
                override_set_at=o.set_at if o else None,
                can_enable=tenant_policy.override_refusal(m.key, True) is None,
                effective=m.key in effective,
            )
        )
    return rows


@router.get("/{user_id}/modules")
async def customer_modules(user_id: uuid.UUID, claims: rbac.TenantsView) -> list[ModuleOverrideRow]:
    async with db_session(_ctx(claims)) as session:
        await _customer(session, user_id)
        return await _module_rows(session, user_id, datetime.now(UTC))


@router.put("/{user_id}/modules/{key}")
async def set_module_override(
    user_id: uuid.UUID, key: str, body: OverrideRequest, claims: rbac.TenantsManage
) -> list[ModuleOverrideRow]:
    if body.enabled is not None:
        refusal = tenant_policy.override_refusal(key, body.enabled)
        if refusal:
            raise UnprocessableError(refusal, "This module cannot be overridden that way for a customer.")
    elif tenant_policy.is_active_module(key):
        raise UnprocessableError("override_active_module", "Active modules follow the active-testing gates.")
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        await _customer(session, user_id)
        if (await session.execute(select(Module.key).where(Module.key == key))).scalar() is None:
            raise NotFoundError("module_not_found", "Unknown module.")
        row = await session.get(TenantModuleOverride, (user_id, key), with_for_update=True)
        before = "" if row is None else str(row.enabled).lower()
        if body.enabled is None:
            if row is not None:
                await session.delete(row)
        elif row is None:
            session.add(
                TenantModuleOverride(
                    user_id=user_id, module_key=key, enabled=body.enabled, set_by=claims.user_id, set_at=now
                )
            )
        else:
            row.enabled, row.set_by, row.set_at = body.enabled, claims.user_id, now
        after = "" if body.enabled is None else str(body.enabled).lower()
        if before != after:
            await audit.record(
                session,
                actor=_actor(claims),
                action="tenant.module_override",
                target=str(user_id),
                metadata={"module": key, "from": before or "default", "to": after or "default"},
            )
        await session.flush()
        return await _module_rows(session, user_id, now)


# ---- limits ----


@router.put("/{user_id}/limits")
async def set_limits(user_id: uuid.UUID, body: CustomLimitSet, claims: rbac.TenantsManage) -> UsageView:
    """Custom limits replace the plan's values (NULL keeps the plan's). Enforced where the plan
    limits are enforced (billing.limits_for: new sites, manual scans per day, concurrency)."""
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        await _customer(session, user_id)
        row = await session.get(TenantLimits, user_id, with_for_update=True)
        before = {f: getattr(row, f) if row else None for f in tenant_policy.LIMIT_FIELDS}
        if row is None:
            row = TenantLimits(user_id=user_id)
            session.add(row)
        for f in tenant_policy.LIMIT_FIELDS:
            setattr(row, f, getattr(body, f))
        row.set_by, row.set_at = claims.user_id, now
        after = {f: getattr(body, f) for f in tenant_policy.LIMIT_FIELDS}
        diff = {f: f"{_plain(before[f])} -> {_plain(after[f])}" for f in after if before[f] != after[f]}
        if diff:
            await audit.record(
                session, actor=_actor(claims), action="tenant.limits", target=str(user_id), metadata=diff
            )
        await session.flush()
        sub = (await session.execute(select(Subscription).where(Subscription.user_id == user_id))).scalar()
        return await _usage(session, user_id, sub, now)


def _plain(v: int | None) -> str:
    return "plan" if v is None else str(v)


# ---- access: API keys and sessions ----


class TenantKeyView(BaseModel):
    id: uuid.UUID
    name: str
    prefix: str
    scopes: list[str]
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None
    status: Literal["active", "expired", "revoked"]


class AccessView(BaseModel):
    api_keys: list[TenantKeyView]
    sessions: list[sessions.SessionView]


class Revoked(BaseModel):
    revoked: int


class SessionsEnded(BaseModel):
    sessions_ended: int


def _key_view(k: ApiKey, now: datetime) -> TenantKeyView:
    status: Literal["active", "expired", "revoked"] = (
        "revoked" if k.revoked_at is not None else "expired" if k.expires_at <= now else "active"
    )
    return TenantKeyView(
        id=k.id,
        name=k.name,
        prefix=k.prefix,
        scopes=list(k.scopes),
        created_at=k.created_at,
        expires_at=k.expires_at,
        last_used_at=k.last_used_at,
        revoked_at=k.revoked_at,
        status=status,
    )


@router.get("/{user_id}/access")
async def customer_access(user_id: uuid.UUID, claims: rbac.TenantsView) -> AccessView:
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        await _customer(session, user_id)
        keys = (
            await session.execute(
                select(ApiKey).where(ApiKey.user_id == user_id).order_by(ApiKey.created_at.desc())
            )
        ).scalars()
        key_views = [_key_view(k, now) for k in keys.all()]
    return AccessView(api_keys=key_views, sessions=await sessions.list_sessions(get_redis(), user_id))


async def _revoke_keys(claims: SessionClaims, user_id: uuid.UUID, key_id: uuid.UUID | None) -> Revoked:
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        await _customer(session, user_id)
        stmt = select(ApiKey).where(ApiKey.user_id == user_id, ApiKey.revoked_at.is_(None))
        if key_id is not None:
            stmt = stmt.where(ApiKey.id == key_id)
        keys = (await session.execute(stmt.with_for_update())).scalars().all()
        if key_id is not None and not keys:
            exists = await session.get(ApiKey, key_id)
            if exists is None or exists.user_id != user_id:
                raise NotFoundError("api_key_not_found", "This API key does not exist.")
        for k in keys:
            k.revoked_at, k.revoked_by = now, claims.user_id
        if keys:
            await audit.record(
                session,
                actor=_actor(claims),
                action="tenant.api_keys_revoked",
                target=str(user_id),
                metadata={"count": str(len(keys)), "scope": "one" if key_id else "all"},
            )
        return Revoked(revoked=len(keys))


@router.post("/{user_id}/api-keys/{key_id}/revoke")
async def revoke_key(user_id: uuid.UUID, key_id: uuid.UUID, claims: rbac.TenantsManage) -> Revoked:
    return await _revoke_keys(claims, user_id, key_id)


@router.post("/{user_id}/api-keys/revoke-all")
async def revoke_all_keys(user_id: uuid.UUID, claims: rbac.TenantsManage) -> Revoked:
    return await _revoke_keys(claims, user_id, None)


@router.post("/{user_id}/sessions/end")
async def end_sessions(user_id: uuid.UUID, claims: rbac.TenantsManage) -> SessionsEnded:
    await _existing(claims, user_id)
    ended = await sessions.end(get_redis(), user_id)
    await _record(claims, "tenant.sessions_ended", user_id, {"count": str(ended), "scope": "all"})
    return SessionsEnded(sessions_ended=ended)


# ---- password reset link (e-mailed to the customer; the admin never sees it) ----


class PasswordResetRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=200)


class PasswordResetSent(BaseModel):
    expires_at: datetime
    sessions_ended: int


@router.post("/{user_id}/password-reset")
async def send_password_reset(
    user_id: uuid.UUID, body: PasswordResetRequest, claims: rbac.TenantsManage
) -> PasswordResetSent:
    """E-mail the customer a one-time reset link (30 minutes): only the customer's mailbox ever
    holds it. Their sessions end now (every token issued before now is refused); two-factor stays.
    A reason is required (audit log). Not for an account without a password: that one gets the
    set-password link instead. Never on yourself (customers only, so an admin never matches)."""
    if user_id == claims.user_id:
        raise UnprocessableError(
            "cannot_reset_own_password", "Use the forgot-password page for your own account."
        )
    reason = _clean(body.reason)
    if reason is None or len(reason) < 3:
        raise UnprocessableError("reason_required", "Give a reason.")
    settings = get_settings()
    if not settings.smtp_host.strip():
        raise ConflictError("email_not_configured", "E-mail is not configured, so the link cannot be sent.")
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        user = await _customer(session, user_id, lock=True)
        if not password_reset.has_password(user):
            raise ConflictError(
                "password_not_set", "This customer has no password yet: create a set-password link."
            )
        if user.disabled_at is not None:
            raise ConflictError("customer_disabled", "This account is disabled: it cannot sign in.")
        row, token = await password_reset.issue(
            session, user_id=user_id, by=claims.user_id, ip_hash=audit.request_ip_hash.get(), now=now
        )
        await audit.record(
            session,
            actor=_actor(claims),
            action="tenant.password_reset_sent",
            target=str(user_id),
            metadata={"reason": reason, "reset": str(row.id)},
        )
        expires = row.expires_at
        # Queue the e-mail before the commit: if the queue is down, the link row and the audit
        # line roll back and the customer's sessions stay as they were (nothing half-done).
        try:
            await jobs.enqueue_password_reset(user.email, password_reset.link(token), user.locale)
        except (RedisError, OSError) as exc:
            raise ServiceUnavailableError(
                "mail_unavailable", "The e-mail could not be queued; try again."
            ) from exc
    redis = get_redis()
    await sessions.invalidate_before(redis, user_id, ttl_seconds=settings.session_ttl_seconds)
    ended = await sessions.end(redis, user_id)
    return PasswordResetSent(expires_at=expires, sessions_ended=ended)


# ---- data export (the admin never receives the content) ----


@router.get("/{user_id}/exports")
async def customer_exports(user_id: uuid.UUID, claims: rbac.TenantsView) -> list[exports.ExportView]:
    await _existing(claims, user_id)
    return await exports.list_for(_ctx(claims), user_id)


@router.post("/{user_id}/exports", status_code=202)
async def request_customer_export(user_id: uuid.UUID, claims: rbac.TenantsManage) -> exports.ExportView:
    """Build an export FOR the customer: it is delivered to the customer's own account
    (Account → Security → Your data). The admin sees its status, size and times only."""
    await _existing(claims, user_id)
    result = await exports.request_export(user_id, by="admin", by_id=claims.user_id)
    await _record(claims, "tenant.export_requested", user_id, {"export": str(result.id), "by": "admin"})
    return result


# ---- activity (audit rows about this customer) ----


class ActivityRow(BaseModel):
    at: datetime
    actor: str
    action: str
    metadata: dict[str, str]


@router.get("/{user_id}/activity")
async def customer_activity(
    user_id: uuid.UUID, claims: rbac.TenantsView, limit: Annotated[int, Query(ge=1, le=200)] = 100
) -> list[ActivityRow]:
    async with db_session(_ctx(claims)) as session:
        await _customer(session, user_id)
        rows = (
            await session.execute(
                select(AuditLog)
                .where(AuditLog.target == str(user_id))
                .order_by(AuditLog.at.desc())
                .limit(limit)
            )
        ).scalars()
        return [
            ActivityRow(
                at=r.at,
                actor=r.actor,
                action=r.action,
                metadata={k: str(v) for k, v in (r.metadata_ or {}).items()},
            )
            for r in rows.all()
        ]


# ---- the customer's side of the one-time link ----


class TokenRequest(BaseModel):
    token: str = Field(min_length=10, max_length=100)


class InviteCheck(BaseModel):
    email: str
    mode: Literal["invite", "direct"]


class AcceptRequest(BaseModel):
    token: str = Field(min_length=10, max_length=100)
    password: str = Field(min_length=1, max_length=1024)
    locale: str | None = Field(default=None, max_length=10)


async def _limit(request: Request) -> None:
    ip = keyed_hash(get_settings().hash_pepper.get_secret_value(), client_ip(request))
    await ratelimit.enforce(get_redis(), "customer-invite", ip, limit=20, window=900)


def _invalid() -> NotFoundError:
    return NotFoundError("customer_invite_invalid", "This link is unknown, used, revoked or expired.")


async def _valid_invite(session: AsyncSession, token: str, now: datetime, *, lock: bool) -> CustomerInvite:
    if not token.startswith(f"{TOKEN_PREFIX}_"):
        raise _invalid()
    stmt = select(CustomerInvite).where(CustomerInvite.token_hash == _hash(token))
    invite = (await session.execute(stmt.with_for_update() if lock else stmt)).scalar_one_or_none()
    if invite is None or invite.accepted_at or invite.revoked_at or invite.expires_at <= now:
        raise _invalid()
    return invite


@invite_router.post("/check")
async def check_invite(body: TokenRequest, request: Request) -> InviteCheck:
    await _limit(request)
    async with db_session(DbContext.system()) as session:
        invite = await _valid_invite(session, body.token, datetime.now(UTC), lock=False)
        return InviteCheck(email=invite.email, mode=invite.mode)


@invite_router.post("/accept")
async def accept_invite(body: AcceptRequest, request: Request) -> InviteCheck:
    """Set the account's password with the one-time link. The person then signs in and sets up
    two-factor authentication like every account."""
    await _limit(request)
    now = datetime.now(UTC)
    async with db_session(DbContext.system()) as session:
        invite = await _valid_invite(session, body.token, now, lock=True)
        email = invite.email
    problem = password_problem(body.password, email)
    if problem:
        raise UnprocessableError("weak_password", "Password does not meet the policy.", {"reason": problem})
    password_hash = await hash_password(body.password)
    async with db_session(DbContext.system()) as session:
        invite = await _valid_invite(session, body.token, now, lock=True)
        if invite.mode == "direct":
            user = await session.get(User, invite.user_id, with_for_update=True) if invite.user_id else None
            if user is None or user.role != "user" or user.password_hash != UNUSABLE_PASSWORD:
                raise _invalid()
            user.password_hash, user.password_changed_at = password_hash, now
        else:
            if (
                await session.execute(select(User.id).where(User.email == invite.email))
            ).scalar() is not None:
                raise ConflictError("email_taken", "An account with this email already exists.")
            user = User(
                email=invite.email,
                password_hash=password_hash,
                role="user",
                locale=match_locale(body.locale) or DEFAULT_LOCALE,
                password_changed_at=now,
            )
            session.add(user)
            await session.flush()
            invite.user_id = user.id
        invite.accepted_at = now
        await audit.record(
            session,
            actor=f"user:{user.id}",
            action="tenant.invite_accepted",
            target=str(user.id),
            metadata={"mode": invite.mode, "invite": str(invite.id)},
        )
        return InviteCheck(email=invite.email, mode=invite.mode)
