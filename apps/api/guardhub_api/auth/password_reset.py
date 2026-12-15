"""Password reset (self-service "forgot password" and admin-sent), migration 0051.

A reset link carries `ghpw_` + 32 random bytes; only its keyed hash (pepper) is stored. It works
once, for 30 minutes, and a newer link (or a completed reset) ends every earlier pending one.

- `POST /auth/password/forgot {email}`: always 202 with the same body, whether or not the account
  exists (no enumeration). Rate-limited per IP (429) and per e-mail hash (silently: still 202).
  The lookup and the e-mail job run as a background task after the answer is sent, so the answer
  takes the same time either way. Unknown, disabled and password-less accounts get nothing
  (password-less customers use the admin's set-password link instead). Admins too, but only
  with two-factor on and at most 3 links a day per account; the reset never touches two-factor.
- `POST /auth/password/reset/check {token}`: 200 with the masked e-mail, else a generic 404
  `password_reset_invalid` (unknown, expired, used or revoked look the same).
- `POST /auth/password/reset {token, password}`: the registration policy, never the current
  password; the row is locked and re-checked, then the password, `password_changed_at` and
  `used_at` are set in one transaction. Every session of the account ends, and every token issued
  before now (pre-2FA ones included) is refused (auth/sessions.invalidate_before). No session is
  created: the person signs in again, two-factor unchanged. Audited `auth.password_reset` (never
  the token), and a "your password was changed" notice is e-mailed.

E-mail goes through the job queue only (`api-jobs` is the one container with SMTP egress).
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, BackgroundTasks, Request, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from guardhub_api.auth import repository, sessions
from guardhub_api.auth.reset_mail import RESET_MINUTES
from guardhub_api.auth.security import hash_password, password_problem, verify_password
from guardhub_api.common import audit, ratelimit
from guardhub_api.common.crypto import keyed_hash, random_token
from guardhub_api.common.errors import NotFoundError, UnprocessableError
from guardhub_api.common.redis import get_redis
from guardhub_api.common.request_meta import client_ip
from guardhub_api.config import get_settings
from guardhub_api.db.models import PasswordReset, User
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.jobs import client as jobs

log = logging.getLogger(__name__)
router = APIRouter(prefix="/auth/password", tags=["auth"])

# Not "ghr": that is GitHub's refresh-token prefix, and secret scanners would flag our links.
TOKEN_PREFIX = "ghpw"  # noqa: S105 - a token prefix, not a secret
FORGOT_IP_LIMIT = 10  # per hour
FORGOT_EMAIL_LIMIT = 3  # per hour; over it the request is accepted and ignored
TOKEN_IP_LIMIT = 20  # check + reset, per 15 minutes
ADMIN_DAILY_LIMIT = 3  # links per admin account per day, on top of the limits above


def _pepper() -> str:
    return get_settings().hash_pepper.get_secret_value()


def token_hash(token: str) -> str:
    return keyed_hash(_pepper(), token)


def expires_at(now: datetime) -> datetime:
    return now + timedelta(minutes=RESET_MINUTES)


def is_usable(row: PasswordReset, now: datetime) -> bool:
    return row.used_at is None and row.revoked_at is None and row.expires_at > now


def has_password(user: User) -> bool:
    """A usable (argon2) password. Directly created customers have none until they use the
    set-password link (admin/tenants.py UNUSABLE_PASSWORD)."""
    return user.password_hash.startswith("$argon2")


def mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    return f"{local[:1]}***@{domain}" if domain else "***"


def link(token: str) -> str:
    return f"{get_settings().public_base_url.rstrip('/')}/account/reset-password?token={token}"


def forgot_link() -> str:
    return f"{get_settings().public_base_url.rstrip('/')}/account/forgot-password"


async def issue(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    by: uuid.UUID | None,
    ip_hash: str | None,
    now: datetime,
) -> tuple[PasswordReset, str]:
    """A fresh link for the account; every earlier pending one stops working. Returns the row and
    the raw token (only ever e-mailed, never stored, logged or shown)."""
    await session.execute(
        update(PasswordReset)
        .where(
            PasswordReset.user_id == user_id,
            PasswordReset.used_at.is_(None),
            PasswordReset.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    token = random_token(TOKEN_PREFIX, 32)
    row = PasswordReset(
        user_id=user_id,
        token_hash=token_hash(token),
        created_at=now,
        expires_at=expires_at(now),
        requested_by=by,
        ip_hash=ip_hash,
    )
    session.add(row)
    await session.flush()
    return row, token


# ---- forgot ----


class ForgotRequest(BaseModel):
    email: EmailStr


class ForgotAccepted(BaseModel):
    accepted: bool = True


async def _admin_may_reset(user: User) -> bool:
    """Admins reset their own password like anyone else, but a reset never stands in for
    two-factor: an admin without it gets no link (sign-in after a reset asks for the code as
    before), and each admin account gets at most ADMIN_DAILY_LIMIT links a day. Lost password
    AND two-factor is not self-service: another admin resets the two-factor (approval), or, with
    no usable super-admin left, the operator runs admin/recover.py on the server."""
    if not user.totp_enabled:
        log.warning("admin_password_reset_refused", extra={"reason": "no_two_factor"})
        return False
    allowed, _ = await ratelimit.hit(
        get_redis(), "password-forgot-admin", str(user.id), ADMIN_DAILY_LIMIT, 24 * 3600
    )
    if not allowed:
        log.warning("admin_password_reset_refused", extra={"reason": "daily_limit"})
    return allowed


async def _issue_self_service(email: str, ip_hash: str) -> None:
    """Runs after the 202 is sent. Never raises, never logs the address or the token."""
    try:
        now = datetime.now(UTC)
        async with db_session(DbContext.system()) as session:
            user = await repository.by_email(session, email)
            if user is None or user.disabled_at is not None or not has_password(user):
                return
            admin = user.role == "admin"
            if admin and not await _admin_may_reset(user):
                return
            row, token = await issue(session, user_id=user.id, by=None, ip_hash=ip_hash, now=now)
            meta = {"reset": str(row.id), "ip_hash": ip_hash}
            if admin:
                meta["admin_role"] = user.admin_role or ""
            await audit.record(
                session,
                actor="anonymous",
                action="auth.admin_password_reset_requested" if admin else "auth.password_reset_requested",
                target=str(user.id),
                metadata=meta,
            )
            address, locale = user.email, user.locale
        await jobs.enqueue_password_reset(address, link(token), locale)
    except Exception as exc:  # the answer was already sent; the person can ask again
        log.warning("password_reset_request_failed", extra={"error": type(exc).__name__})


@router.post("/forgot", status_code=status.HTTP_202_ACCEPTED)
async def forgot(body: ForgotRequest, request: Request, background: BackgroundTasks) -> ForgotAccepted:
    redis = get_redis()
    ip_hash = keyed_hash(_pepper(), client_ip(request))
    await ratelimit.enforce(redis, "password-forgot-ip", ip_hash, limit=FORGOT_IP_LIMIT, window=3600)
    email = str(body.email).lower()
    allowed, _ = await ratelimit.hit(
        redis, "password-forgot-email", keyed_hash(_pepper(), email), FORGOT_EMAIL_LIMIT, 3600
    )
    if allowed:
        background.add_task(_issue_self_service, email, ip_hash[:16])
    return ForgotAccepted()


# ---- check and reset ----


class TokenRequest(BaseModel):
    token: str = Field(min_length=10, max_length=100)


class ResetRequest(BaseModel):
    token: str = Field(min_length=10, max_length=100)
    password: str = Field(min_length=1, max_length=1024)


class ResetCheck(BaseModel):
    valid: bool = True
    email: str  # masked: the link already proves access to the mailbox, the page only confirms it


class ResetDone(BaseModel):
    reset: bool = True


async def _limit(request: Request) -> None:
    await ratelimit.enforce(
        get_redis(), "password-reset", keyed_hash(_pepper(), client_ip(request)), TOKEN_IP_LIMIT, 900
    )


def _invalid() -> NotFoundError:
    return NotFoundError("password_reset_invalid", "This link is unknown, used or expired.")


async def _valid(
    session: AsyncSession, token: str, now: datetime, *, lock: bool
) -> tuple[PasswordReset, User]:
    if not token.startswith(f"{TOKEN_PREFIX}_"):
        raise _invalid()
    stmt = select(PasswordReset).where(PasswordReset.token_hash == token_hash(token))
    row = (await session.execute(stmt.with_for_update() if lock else stmt)).scalar_one_or_none()
    if row is None or not is_usable(row, now):
        raise _invalid()
    user = await session.get(User, row.user_id, with_for_update=lock)
    if user is None or user.disabled_at is not None or not has_password(user):
        raise _invalid()
    return row, user


@router.post("/reset/check")
async def check(body: TokenRequest, request: Request) -> ResetCheck:
    await _limit(request)
    async with db_session(DbContext.system()) as session:
        _, user = await _valid(session, body.token, datetime.now(UTC), lock=False)
        return ResetCheck(email=mask_email(user.email))


@router.post("/reset")
async def reset(body: ResetRequest, request: Request) -> ResetDone:
    await _limit(request)
    async with db_session(DbContext.system()) as session:
        _, user = await _valid(session, body.token, datetime.now(UTC), lock=False)
        email, current = user.email, user.password_hash
    problem = password_problem(body.password, email)
    if problem is None and await verify_password(current, body.password):
        problem = "same_as_current"
    if problem:
        raise UnprocessableError("weak_password", "Password does not meet the policy.", {"reason": problem})
    new_hash = await hash_password(body.password)
    now = datetime.now(UTC)
    async with db_session(DbContext.system()) as session:
        # Locked and checked again: two submissions of one link cannot both succeed.
        row, user = await _valid(session, body.token, now, lock=True)
        user.password_hash, user.password_changed_at = new_hash, now
        row.used_at = now
        await session.execute(
            update(PasswordReset)
            .where(
                PasswordReset.user_id == user.id,
                PasswordReset.id != row.id,
                PasswordReset.used_at.is_(None),
                PasswordReset.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        await audit.record(
            session,
            actor=f"user:{user.id}",
            action="auth.password_reset",
            target=str(user.id),
            metadata={
                "reset": str(row.id),
                "via": "admin" if row.requested_by else "self",
                "role": user.role,
            },
        )
        user_id, address, locale = user.id, user.email, user.locale
    redis = get_redis()
    await sessions.invalidate_before(redis, user_id, ttl_seconds=get_settings().session_ttl_seconds)
    await sessions.end(redis, user_id)
    try:
        await jobs.enqueue_password_changed(address, forgot_link(), locale)
    except Exception as exc:  # the reset itself is done; the notice is best effort
        log.warning("password_changed_notice_failed", extra={"error": type(exc).__name__})
    return ResetDone()
