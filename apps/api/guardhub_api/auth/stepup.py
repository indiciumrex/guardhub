"""Step-up MFA for critical console actions (docs/admin/rbac.md).

The acting admin confirms with their own current authenticator code: the same check as the
"reset two-factor by another admin" flow (auth/recovery.current_code_ok), so a code is accepted
once (replay protection, `gh:totp:last:<user>`) and tries are rate-limited (5 per 5 minutes).
A stolen session cookie alone is never enough. A wrong code is audited as `auth.totp_failed`.
"""

from __future__ import annotations

from guardhub_api.auth import recovery
from guardhub_api.auth.security import SessionClaims
from guardhub_api.common import audit, ratelimit
from guardhub_api.common.errors import ForbiddenError, UnauthenticatedError
from guardhub_api.common.redis import get_redis
from guardhub_api.config import get_settings
from guardhub_api.db.models import User
from guardhub_api.db.session import DbContext, db_session

CODE_PATTERN = r"^\d{6}$"


async def verify(claims: SessionClaims, code: str | None, *, via: str) -> None:
    """Raise unless `code` is a current, unused authenticator code of the acting admin."""
    if not code:
        raise ForbiddenError("step_up_required", "Confirm with your current authenticator code.")
    redis = get_redis()
    await ratelimit.enforce(redis, "totp", str(claims.user_id), limit=5, window=300)
    async with db_session(DbContext(role="admin", user_id=claims.user_id)) as session:
        actor = await session.get(User, claims.user_id)
        if actor is None or not actor.totp_secret:
            raise ForbiddenError("mfa_required", "Complete two-factor authentication first.")
        secret = get_settings().keyring.decrypt(actor.totp_secret, associated_data=str(actor.id).encode())
        confirmed = await recovery.current_code_ok(redis, actor, code, secret)
        if not confirmed:  # committed with this transaction, before the refusal below
            await audit.record(
                session,
                actor=f"admin:{claims.user_id}",
                action="auth.totp_failed",
                target=str(claims.user_id),
                metadata={"via": via},
            )
    if not confirmed:
        raise UnauthenticatedError("invalid_totp", "Your own authenticator code is not valid.")
