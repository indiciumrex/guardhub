"""Operator CLI: break-glass recovery of a super-admin who lost BOTH the password and two-factor.

Not self-service and not an HTTP route. It runs only on the server, by an operator with shell
access, after the person's identity was confirmed out of band:

    docker compose exec api python -m guardhub_api.admin.recover super-admin you@example.com \\
        --confirm you@example.com --operator "<who runs this>" --reason "<ticket / why>"

The ordinary paths come first and this one refuses while any of them works:
- lost password only: "forgot password" (admins too, two-factor still asked at sign-in);
- lost two-factor only: recovery codes, or another admin resets it (step-up + approval);
- lost both, another super-admin can still sign in with two-factor: that admin resets the
  two-factor (approval), then "forgot password".
So it runs only when NO other active super-admin with two-factor exists.

What it does, in one transaction: two-factor and recovery codes are cleared, a 30-minute
single-use reset link is issued (earlier links stop working), and the action is audited
(`admin.break_glass_recovery`, with operator and reason; never the link). Then every session of
the account ends, and the link is e-mailed to the account's own address only; it is never
printed. The next sign-in must enrol a new two-factor before any dashboard or console access
(a full session needs two-factor). At most once a day per account.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import UTC, datetime

from sqlalchemy import func, select

from guardhub_api.auth import password_reset, recovery, repository, sessions
from guardhub_api.common import audit, ratelimit
from guardhub_api.common.redis import get_redis
from guardhub_api.config import get_settings
from guardhub_api.db.models import User
from guardhub_api.db.session import DbContext, db_session, dispose_engine
from guardhub_api.jobs import client as jobs

SUPER_ADMIN = "super_admin"
DAILY_LIMIT = 1


class RefusedError(Exception):
    pass


async def recover_super_admin(email: str, *, confirm: str, operator: str, reason: str) -> str:
    """Returns a line for the operator (masked address and expiry). Raises RefusedError."""
    email, operator, reason = email.strip().lower(), operator.strip(), reason.strip()
    if confirm.strip().lower() != email:
        raise RefusedError("--confirm must repeat the e-mail address exactly")
    if len(operator) < 2 or len(reason) < 10:
        raise RefusedError("--operator (who runs this) and --reason (at least 10 characters) are required")
    if not get_settings().smtp_host.strip():
        raise RefusedError("e-mail is not configured: the link can only go to the account's mailbox")
    now = datetime.now(UTC)
    redis = get_redis()
    async with db_session(DbContext.system()) as session:
        user = await repository.by_email(session, email)
        if user is None or user.role != "admin" or user.admin_role != SUPER_ADMIN:
            raise RefusedError("no super-admin with this e-mail address")
        if user.disabled_at is not None:
            raise RefusedError("the account is disabled")
        others = (
            await session.execute(
                select(func.count())
                .select_from(User)
                .where(
                    User.role == "admin",
                    User.admin_role == SUPER_ADMIN,
                    User.disabled_at.is_(None),
                    User.totp_enabled.is_(True),
                    User.id != user.id,
                )
            )
        ).scalar_one()
        if others:
            raise RefusedError(
                "another super-admin can sign in: they reset this account's two-factor in the "
                "console (approval), then the person uses 'forgot password'"
            )
        allowed, _ = await ratelimit.hit(redis, "admin-break-glass", str(user.id), DAILY_LIMIT, 24 * 3600)
        if not allowed:
            raise RefusedError("already recovered in the last 24 hours")
        user.totp_enabled, user.totp_secret = False, None
        await recovery.clear(session, user.id)
        row, token = await password_reset.issue(session, user_id=user.id, by=None, ip_hash=None, now=now)
        await audit.record(
            session,
            actor="operator:cli",
            action="admin.break_glass_recovery",
            target=str(user.id),
            metadata={"operator": operator[:100], "reason": reason[:200], "reset": str(row.id)},
        )
        # Queued before the commit: if the queue is down nothing above is kept.
        await jobs.enqueue_password_reset(user.email, password_reset.link(token), user.locale)
        user_id, expires = user.id, row.expires_at
    await sessions.invalidate_before(redis, user_id, ttl_seconds=get_settings().session_ttl_seconds)
    await sessions.end(redis, user_id)
    await redis.delete(f"gh:totp:last:{user_id}")  # replay guard of the old secret: re-enrolment starts fresh
    return (
        f"reset link e-mailed to {password_reset.mask_email(email)}, valid until "
        f"{expires:%Y-%m-%d %H:%M} UTC; two-factor cleared, sessions ended. The next sign-in "
        "enrols a new two-factor."
    )


async def _run(args: argparse.Namespace) -> int:
    try:
        print(
            await recover_super_admin(
                args.email, confirm=args.confirm, operator=args.operator, reason=args.reason
            )
        )
        return 0
    except RefusedError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    finally:
        await dispose_engine()


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("kind", choices=["super-admin"])
    parser.add_argument("email")
    parser.add_argument("--confirm", required=True, help="the e-mail address again")
    parser.add_argument("--operator", required=True, help="who runs this (kept in the audit log)")
    parser.add_argument("--reason", required=True, help="why, with the ticket (kept in the audit log)")
    return asyncio.run(_run(parser.parse_args()))


if __name__ == "__main__":
    raise SystemExit(main())
