"""Users & sessions (Admin Panel, Prompt 2 §5) and console roles (docs/admin/rbac.md). The data
boundary stays in the database (RLS); each route needs a console permission (auth/rbac.py).

- Disable / enable an account. Disabling ends every session at once, stops sign-in and the
  account's API keys. An admin can never disable themselves or the last active admin.
- See and end an account's sessions (one or all).
- Failed sign-ins: password and two-factor failures from the audit log, with the keyed IP hash.
- Admin invitations: a one-time link (72 h, bound to one e-mail, hash stored). It makes an
  account an admin only when that exact e-mail is signed in with two-factor and accepts it.
- Console roles: a super admin changes another admin's role. Changing a role, disabling or
  enabling an admin and resetting two-factor are critical actions (step-up code + reason +
  approval, admin/approvals.py).
Every action is audited.
"""

from __future__ import annotations

import contextlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from guardhub_api.admin import approvals
from guardhub_api.auth import rbac, recovery, sessions, stepup
from guardhub_api.auth import service as auth_service
from guardhub_api.auth.deps import FullSession, set_session_cookie
from guardhub_api.auth.security import SessionClaims
from guardhub_api.common import audit
from guardhub_api.common.crypto import keyed_hash, random_token
from guardhub_api.common.errors import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    UnprocessableError,
)
from guardhub_api.common.redis import get_redis
from guardhub_api.common.request_meta import client_ip
from guardhub_api.config import get_settings
from guardhub_api.db.models import AdminInvite, AuditLog, TenantProfile, User
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.jobs import client as jobs

router = APIRouter(prefix="/admin/people", tags=["admin"])
accept_router = APIRouter(prefix="/auth/admin-invite", tags=["auth"])
INVITE_HOURS = 72
FAILED_ACTIONS = ("auth.login_failed", "auth.totp_failed")
INVITED_ADMIN_ROLE = "analyst"  # least privilege; a super admin assigns more (roles.assign)


def _ctx(claims: SessionClaims) -> DbContext:
    return DbContext(role="admin", user_id=claims.user_id)


def _hash(token: str) -> str:
    return keyed_hash(get_settings().hash_pepper.get_secret_value(), token)


def _actor(claims: SessionClaims) -> str:
    return f"admin:{claims.user_id}"


# ---- accounts ----


class AccountState(BaseModel):
    id: uuid.UUID
    disabled_at: datetime | None
    sessions_ended: int = 0


Code = Annotated[str | None, Field(pattern=stepup.CODE_PATTERN)]


class DisableRequest(BaseModel):
    reason: str = Field(default="", max_length=200)
    code: Code = None  # the acting admin's own code: needed when the account is an admin


class EnableRequest(BaseModel):
    reason: str = Field(default="", max_length=200)
    code: Code = None  # needed when the account is an admin


async def _active_admins(session: AsyncSession) -> int:
    stmt = select(func.count()).select_from(User).where(User.role == "admin", User.disabled_at.is_(None))
    return int((await session.execute(stmt)).scalar_one())


async def _active_super_admins(session: AsyncSession) -> int:
    stmt = (
        select(func.count())
        .select_from(User)
        .where(User.role == "admin", User.admin_role == "super_admin", User.disabled_at.is_(None))
    )
    return int((await session.execute(stmt)).scalar_one())


async def _target(claims: SessionClaims, user_id: uuid.UUID) -> User:
    async with db_session(_ctx(claims)) as session:
        user = await session.get(User, user_id)
    if user is None:
        raise NotFoundError("user_not_found", "User not found.")
    return user


def _is_self(ctx: DbContext, by: uuid.UUID, user_id: uuid.UUID) -> bool:
    return user_id in (by, ctx.user_id)


async def _disable(
    ctx: DbContext, actor: str, by: uuid.UUID, user_id: uuid.UUID, meta: dict[str, str]
) -> AccountState:
    if _is_self(ctx, by, user_id):
        raise UnprocessableError("cannot_disable_self", "You cannot disable your own account.")
    async with db_session(ctx) as session:
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFoundError("user_not_found", "User not found.")
        if user.disabled_at is None:
            if user.role == "admin" and await _active_admins(session) <= 1:
                raise UnprocessableError("last_admin", "The last active admin cannot be disabled.")
            if user.admin_role == "super_admin" and await _active_super_admins(session) <= 1:
                raise UnprocessableError("last_super_admin", "The last active super admin must stay.")
            user.disabled_at, user.disabled_by = datetime.now(UTC), by
            await audit.record(
                session,
                actor=actor,
                action="user.disabled",
                target=str(user.id),
                metadata={**meta, "role": user.role},
            )
        disabled_at = user.disabled_at
    ended = await sessions.end(get_redis(), user_id)
    return AccountState(id=user_id, disabled_at=disabled_at, sessions_ended=ended)


async def _enable(
    ctx: DbContext, actor: str, user_id: uuid.UUID, meta: dict[str, str] | None
) -> AccountState:
    async with db_session(ctx) as session:
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFoundError("user_not_found", "User not found.")
        profile = await session.get(TenantProfile, user_id)
        if profile is not None and (profile.suspended_at or profile.archived_at):
            # a suspended or archived customer is lifted on its customer page (a critical action)
            raise ConflictError("tenant_held", "Lift the suspension or archive on the customer page instead.")
        if user.disabled_at is not None:
            user.disabled_at, user.disabled_by = None, None
            await audit.record(
                session, actor=actor, action="user.enabled", target=str(user.id), metadata=meta
            )
    return AccountState(id=user_id, disabled_at=None)


@approvals.executor("user.admin_disable")
async def _approved_disable(e: approvals.Execution) -> AccountState:
    return await _disable(e.ctx, e.actor, e.requested_by, uuid.UUID(e.target), e.audit_meta())


@approvals.executor("user.admin_enable")
async def _approved_enable(e: approvals.Execution) -> AccountState:
    return await _enable(e.ctx, e.actor, uuid.UUID(e.target), e.audit_meta())


def _answer[M: BaseModel](result: BaseModel | JSONResponse, model: type[M]) -> M | JSONResponse:
    return result if isinstance(result, JSONResponse) else model.model_validate(result)


@router.post("/{user_id}/disable", response_model=None)
async def disable(
    user_id: uuid.UUID, body: DisableRequest, claims: rbac.UsersManage
) -> AccountState | JSONResponse:
    """Customers: at once. Admins: a critical action (step-up code + reason + approval)."""
    if user_id == claims.user_id:
        raise UnprocessableError("cannot_disable_self", "You cannot disable your own account.")
    user = await _target(claims, user_id)
    if user.role == "admin" and user.disabled_at is None:
        async with db_session(_ctx(claims)) as session:
            if await _active_admins(session) <= 1:
                raise UnprocessableError("last_admin", "The last active admin cannot be disabled.")
        result = await approvals.run(
            claims, action="user.admin_disable", target=str(user_id), reason=body.reason, code=body.code
        )
        return _answer(result, AccountState)
    return await _disable(
        _ctx(claims), _actor(claims), claims.user_id, user_id, {"reason": body.reason.strip()[:200]}
    )


@router.post("/{user_id}/enable", response_model=None)
async def enable(
    user_id: uuid.UUID, claims: rbac.UsersManage, body: EnableRequest | None = None
) -> AccountState | JSONResponse:
    """Customers: at once. Admins: a critical action (step-up code + reason + approval)."""
    user = await _target(claims, user_id)
    if user.role == "admin" and user.disabled_at is not None:
        body = body or EnableRequest()
        result = await approvals.run(
            claims, action="user.admin_enable", target=str(user_id), reason=body.reason, code=body.code
        )
        return _answer(result, AccountState)
    return await _enable(_ctx(claims), _actor(claims), user_id, None)


class ResetTwoFactorRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=200)
    code: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")  # the acting admin's own code


async def _reset_two_factor(
    ctx: DbContext, actor: str, by: uuid.UUID, user_id: uuid.UUID, meta: dict[str, str]
) -> AccountState:
    if _is_self(ctx, by, user_id):
        raise UnprocessableError(
            "cannot_reset_self", "Use your recovery codes; another admin can reset yours."
        )
    async with db_session(ctx) as session:
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFoundError("user_not_found", "User not found.")
        user.totp_enabled, user.totp_secret = False, None
        await recovery.clear(session, user_id)
        await audit.record(
            session,
            actor=actor,
            action="user.two_factor_reset",
            target=str(user_id),
            metadata={**meta, "role": user.role},
        )
        disabled_at = user.disabled_at
    ended = await sessions.end(get_redis(), user_id)
    return AccountState(id=user_id, disabled_at=disabled_at, sessions_ended=ended)


@approvals.executor("user.two_factor_reset")
async def _approved_reset(e: approvals.Execution) -> AccountState:
    return await _reset_two_factor(e.ctx, e.actor, e.requested_by, uuid.UUID(e.target), e.audit_meta())


@router.post("/{user_id}/reset-two-factor", response_model=None)
async def reset_two_factor(
    user_id: uuid.UUID, body: ResetTwoFactorRequest, claims: rbac.UsersManage
) -> AccountState | JSONResponse:
    """Another admin (never yourself), confirming with their own current authenticator code, clears
    an account's two-factor setup: its sessions end, its recovery codes are deleted, and it must
    sign in with its password and set up two-factor again. A critical action: when another
    eligible admin exists, it waits for their approval (202)."""
    if user_id == claims.user_id:
        raise UnprocessableError(
            "cannot_reset_self", "Use your recovery codes; another admin can reset yours."
        )
    await _target(claims, user_id)
    result = await approvals.run(
        claims, action="user.two_factor_reset", target=str(user_id), reason=body.reason, code=body.code
    )
    return _answer(result, AccountState)


# ---- console roles (RBAC, docs/admin/rbac.md) ----


class AdminRoleRequest(BaseModel):
    admin_role: rbac.AdminRole
    reason: str = Field(min_length=3, max_length=200)
    code: Code = None


class AdminRoleState(BaseModel):
    id: uuid.UUID
    admin_role: str | None


async def _assign_role(
    ctx: DbContext, actor: str, by: uuid.UUID, user_id: uuid.UUID, *, new_role: str, meta: dict[str, str]
) -> AdminRoleState:
    if new_role not in rbac.ROLES:
        raise UnprocessableError("admin_role_invalid", "Choose one of the console roles.")
    if _is_self(ctx, by, user_id):
        raise UnprocessableError("cannot_change_own_role", "Another admin must change your role.")
    async with db_session(ctx) as session:
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFoundError("user_not_found", "User not found.")
        if user.role != "admin":
            raise UnprocessableError("not_an_admin", "Only an admin has a console role.")
        previous = user.admin_role
        if previous == new_role:
            return AdminRoleState(id=user_id, admin_role=previous)
        if (
            previous == "super_admin"
            and user.disabled_at is None
            and await _active_super_admins(session) <= 1
        ):
            raise UnprocessableError("last_super_admin", "The last active super admin must stay.")
        user.admin_role = new_role
        await audit.record(
            session,
            actor=actor,
            action="user.admin_role_changed",
            target=str(user_id),
            metadata={**meta, "from": previous or "", "to": new_role},
        )
    return AdminRoleState(id=user_id, admin_role=new_role)


@approvals.executor("admin.role_assign")
async def _approved_role(e: approvals.Execution) -> AdminRoleState:
    new_role = e.payload.get("admin_role", "")
    return await _assign_role(
        e.ctx, e.actor, e.requested_by, uuid.UUID(e.target), new_role=new_role, meta=e.audit_meta()
    )


@router.patch("/{user_id}/admin-role", response_model=None)
async def assign_admin_role(
    user_id: uuid.UUID, body: AdminRoleRequest, claims: rbac.RolesAssign
) -> AdminRoleState | JSONResponse:
    """Change an admin's console role: a critical action (step-up code + reason + approval)."""
    if user_id == claims.user_id:
        raise UnprocessableError("cannot_change_own_role", "Another admin must change your role.")
    user = await _target(claims, user_id)
    if user.role != "admin":
        raise UnprocessableError("not_an_admin", "Only an admin has a console role.")
    result = await approvals.run(
        claims,
        action="admin.role_assign",
        target=str(user_id),
        reason=body.reason,
        code=body.code,
        payload={"admin_role": body.admin_role},
    )
    return _answer(result, AdminRoleState)


# ---- sessions ----


class EndSessionsRequest(BaseModel):
    jti: str | None = Field(default=None, max_length=64)  # None: all sessions


async def _existing(claims: SessionClaims, user_id: uuid.UUID) -> None:
    async with db_session(_ctx(claims)) as session:
        if await session.get(User, user_id) is None:
            raise NotFoundError("user_not_found", "User not found.")


@router.get("/{user_id}/sessions")
async def list_sessions(user_id: uuid.UUID, claims: rbac.UsersView) -> list[sessions.SessionView]:
    await _existing(claims, user_id)
    return await sessions.list_sessions(get_redis(), user_id)


@router.post("/{user_id}/sessions/end")
async def end_sessions(
    user_id: uuid.UUID, body: EndSessionsRequest, claims: rbac.UsersManage
) -> AccountState:
    await _existing(claims, user_id)
    ended = await sessions.end(get_redis(), user_id, body.jti)
    async with db_session(_ctx(claims)) as session:
        await audit.record(
            session,
            actor=_actor(claims),
            action="user.sessions_ended",
            target=str(user_id),
            metadata={"count": str(ended), "scope": "one" if body.jti else "all"},
        )
        user = await session.get(User, user_id)
        return AccountState(id=user_id, disabled_at=user.disabled_at if user else None, sessions_ended=ended)


# ---- failed sign-ins ----


class FailedSignIn(BaseModel):
    at: datetime
    kind: Literal["password", "two_factor"]
    account: str | None  # the account's e-mail when it exists, else None (unknown address)
    ip_hash: str


class FailedSignIns(BaseModel):
    hours: int
    total: int
    by_account: dict[str, int]
    recent: list[FailedSignIn]


@router.get("/security/failed-sign-ins")
async def failed_sign_ins(claims: rbac.AuditRead, hours: int = Query(default=24)) -> FailedSignIns:
    if hours not in (1, 24, 168):  # an int query: a Literal of ints rejects "24" from the URL
        raise UnprocessableError("failed_sign_ins_hours_invalid", "Choose 1, 24 or 168 hours.")
    since = datetime.now(UTC) - timedelta(hours=hours)
    async with db_session(_ctx(claims)) as session:
        rows = (
            (
                await session.execute(
                    select(AuditLog)
                    .where(AuditLog.action.in_(FAILED_ACTIONS), AuditLog.at >= since)
                    .order_by(AuditLog.at.desc())
                    .limit(2000)
                )
            )
            .scalars()
            .all()
        )
        ids = set()
        for r in rows:
            with contextlib.suppress(ValueError):  # "unknown" for an address with no account
                ids.add(uuid.UUID(r.target))
        emails = (
            dict((await session.execute(select(User.id, User.email).where(User.id.in_(ids)))).all())
            if ids
            else {}
        )
    recent: list[FailedSignIn] = []
    counts: dict[str, int] = {}
    for r in rows:
        try:
            account = emails.get(uuid.UUID(r.target))
        except ValueError:
            account = None
        name = account or "unknown"
        counts[name] = counts.get(name, 0) + 1
        if len(recent) < 100:
            recent.append(
                FailedSignIn(
                    at=r.at,
                    kind="password" if r.action == "auth.login_failed" else "two_factor",
                    account=account,
                    ip_hash=str(r.metadata_.get("ip_hash", "")),
                )
            )
    top = dict(sorted(counts.items(), key=lambda kv: -kv[1])[:20])
    return FailedSignIns(hours=hours, total=len(rows), by_account=top, recent=recent)


# ---- admin invitations ----


class InviteRequest(BaseModel):
    email: EmailStr


class InviteView(BaseModel):
    id: uuid.UUID
    email: str
    created_at: datetime
    expires_at: datetime
    status: Literal["pending", "accepted", "expired", "revoked"]


class CreatedInvite(BaseModel):
    invite: InviteView
    link: str  # shown once, and e-mailed to the invited address
    emailed: bool  # the mail was queued (SMTP configured); delivery itself runs in api-jobs


def _invite_view(i: AdminInvite, now: datetime) -> InviteView:
    status: Literal["pending", "accepted", "expired", "revoked"] = (
        "accepted"
        if i.accepted_at
        else "revoked"
        if i.revoked_at
        else "expired"
        if i.expires_at <= now
        else "pending"
    )
    return InviteView(id=i.id, email=i.email, created_at=i.created_at, expires_at=i.expires_at, status=status)


@router.get("/invites")
async def list_invites(claims: rbac.UsersView) -> list[InviteView]:
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        rows = (
            await session.execute(select(AdminInvite).order_by(AdminInvite.created_at.desc()).limit(50))
        ).scalars()
        return [_invite_view(i, now) for i in rows.all()]


@router.post("/invites", status_code=201)
async def create_invite(body: InviteRequest, claims: rbac.RolesAssign) -> CreatedInvite:
    email = str(body.email).lower()
    token = random_token("ghi", 32)
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        existing = (await session.execute(select(User.role).where(User.email == email))).scalar()
        if existing == "admin":
            raise ConflictError("already_admin", "This account is already an admin.")
        invite = AdminInvite(
            email=email,
            token_hash=_hash(token),
            invited_by=claims.user_id,
            created_at=now,
            expires_at=now + timedelta(hours=INVITE_HOURS),
        )
        session.add(invite)
        await session.flush()
        await audit.record(
            session,
            actor=_actor(claims),
            action="admin_invite.created",
            target=str(invite.id),
            metadata={"email": email},
        )
        view = _invite_view(invite, now)
    settings = get_settings()
    link = f"{settings.public_base_url.rstrip('/')}/account/admin-invite?token={token}"
    emailed = False
    if settings.smtp_host.strip():
        async with db_session(_ctx(claims)) as session:
            locale = (
                await session.execute(select(User.locale).where(User.id == claims.user_id))
            ).scalar() or "en"
        try:
            await jobs.enqueue_admin_invite(email, link, locale)
            emailed = True
        except Exception:  # the link is still shown once: the invitation does not depend on mail
            emailed = False
    return CreatedInvite(invite=view, link=link, emailed=emailed)


@router.post("/invites/{invite_id}/revoke")
async def revoke_invite(invite_id: uuid.UUID, claims: rbac.UsersManage) -> InviteView:
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        invite = await session.get(AdminInvite, invite_id, with_for_update=True)
        if invite is None:
            raise NotFoundError("invite_not_found", "This invitation does not exist.")
        if invite.accepted_at is None and invite.revoked_at is None:
            invite.revoked_at = now
            await audit.record(
                session, actor=_actor(claims), action="admin_invite.revoked", target=str(invite.id)
            )
        return _invite_view(invite, now)


class AcceptRequest(BaseModel):
    token: str = Field(min_length=10, max_length=100)


class Accepted(BaseModel):
    role: Literal["admin"]


@accept_router.post("/accept")
async def accept_invite(
    body: AcceptRequest, claims: FullSession, request: Request, response: Response
) -> Accepted:
    """The invited person, signed in with two-factor as exactly the invited e-mail, becomes an admin."""
    now = datetime.now(UTC)
    async with db_session(DbContext.system()) as session:
        invite = (
            await session.execute(
                select(AdminInvite).where(AdminInvite.token_hash == _hash(body.token)).with_for_update()
            )
        ).scalar_one_or_none()
        user = await session.get(User, claims.user_id, with_for_update=True)
        valid = (
            invite is not None
            and invite.accepted_at is None
            and invite.revoked_at is None
            and invite.expires_at > now
        )
        if not valid or user is None or invite is None:
            raise NotFoundError("invite_invalid", "This invitation is unknown, used, revoked or expired.")
        if user.email != invite.email:
            raise ForbiddenError("invite_wrong_account", "Sign in with the invited e-mail address to accept.")
        if not (claims.mfa and user.totp_enabled) or user.disabled_at is not None:
            raise ForbiddenError("mfa_required", "Complete two-factor authentication first.")
        invite.accepted_at, invite.accepted_by = now, user.id
        previous, user.role = user.role, "admin"
        user.admin_role = user.admin_role or INVITED_ADMIN_ROLE
        await audit.record(
            session, actor=f"user:{user.id}", action="admin_invite.accepted", target=str(invite.id)
        )
        await audit.record(
            session,
            actor=f"user:{user.id}",
            action="user.role_changed",
            target=str(user.id),
            metadata={"from": previous, "to": "admin", "via": "invite", "admin_role": user.admin_role},
        )
        fresh_user = user
    redis = get_redis()
    await auth_service.revoke(redis, claims)  # the old session carried the old role
    fresh = auth_service.full_session(fresh_user)
    set_session_cookie(response, fresh)
    await sessions.forget(redis, claims.user_id, claims.jti)
    await sessions.record(
        redis,
        fresh,
        ip_hash=keyed_hash(get_settings().hash_pepper.get_secret_value(), client_ip(request)),
        user_agent=request.headers.get("user-agent", ""),
    )
    return Accepted(role="admin")
