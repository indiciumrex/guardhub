"""Password reset against real PostgreSQL + Redis (migration 0051): forgot → e-mail job with the
token → check → reset → every earlier session and token refused → sign-in with the new password
still asks for two-factor. Links are single use, expire, and a newer one replaces an older one;
unknown, disabled and password-less accounts get the same 202 and nothing else; rate limits;
the admin path (tenants.manage, a reason, never on yourself, never for password-less accounts);
audit rows never hold the token. A password change keeps this device signed in and refuses
every token issued before it."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlparse

import httpx
import pyotp
import pytest
from redis.asyncio import Redis
from sqlalchemy import select, update

from guardhub_api.auth import password_reset
from guardhub_api.config import get_settings
from guardhub_api.db.models import AuditLog, PasswordReset, User
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.jobs import client as jobs

from .conftest import new_client, next_code, signed_in
from .test_active import make_admin

PASSWORD = "a-Strong-passphrase-42"
NEW_PASSWORD = "another-Long-passphrase-77"
FORGOT = "/api/v1/auth/password/forgot"
CHECK = "/api/v1/auth/password/reset/check"
RESET = "/api/v1/auth/password/reset"
CUSTOMERS = "/api/v1/admin/customers"

Mail = tuple[str, str, str, str]  # kind, address, link, locale


@pytest.fixture(autouse=True)
async def _fresh_rate_limits(redis: Redis) -> AsyncIterator[None]:
    yield


@pytest.fixture
def mails(monkeypatch: pytest.MonkeyPatch) -> list[Mail]:
    """The e-mail jobs the API enqueued (the worker itself is covered by the unit tests)."""
    sent: list[Mail] = []

    async def reset_job(email: str, link: str, locale: str) -> None:
        sent.append(("reset", email, link, locale))

    async def changed_job(email: str, forgot_link: str, locale: str) -> None:
        sent.append(("changed", email, forgot_link, locale))

    monkeypatch.setattr(jobs, "enqueue_password_reset", reset_job)
    monkeypatch.setattr(jobs, "enqueue_password_changed", changed_job)
    return sent


def _token(link: str) -> str:
    return parse_qs(urlparse(link).query)["token"][0]


def _resets(mails: list[Mail], email: str) -> list[str]:
    return [_token(link) for kind, to, link, _ in mails if kind == "reset" and to == email]


async def _user(email: str) -> User:
    async with db_session(DbContext.system()) as session:
        return (await session.execute(select(User).where(User.email == email))).scalar_one()


async def _audit(target: str) -> list[AuditLog]:
    async with db_session(DbContext.system()) as session:
        rows = await session.execute(select(AuditLog).where(AuditLog.target == target))
        return list(rows.scalars().all())


async def test_forgot_check_reset_ends_every_session_and_keeps_two_factor(
    client: httpx.AsyncClient, redis: Redis, mails: list[Mail]
) -> None:
    email, secret = await signed_in(client)  # locale "tr"
    user = await _user(email)
    async with (
        new_client("198.51.100.120") as laptop,
        new_client("198.51.100.121") as half,
        new_client("198.51.100.122") as anon,
    ):
        r = await laptop.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
        assert r.status_code == 200
        assert (
            await laptop.post("/api/v1/auth/2fa/verify", json={"code": next_code(secret)})
        ).status_code == 200
        # a pre-2FA token: never in the session registry, so only the cut-off can end it
        assert (
            await half.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
        ).status_code == 200
        await asyncio.sleep(1.1)  # the cut-off has one-second resolution (JWT iat)

        r = await anon.post(FORGOT, json={"email": email.upper()})
        assert r.status_code == 202 and r.json() == {"accepted": True}
        tokens = _resets(mails, email)
        assert len(tokens) == 1 and tokens[0].startswith("ghpw_")
        assert mails[0][2].startswith(
            f"{get_settings().public_base_url.rstrip('/')}/account/reset-password?token="
        )
        assert mails[0][3] == "tr"  # the account's language
        token = tokens[0]
        async with db_session(DbContext.system()) as session:
            row = (
                await session.execute(select(PasswordReset).where(PasswordReset.user_id == user.id))
            ).scalar_one()
        assert row.token_hash == password_reset.token_hash(token) != token
        assert row.requested_by is None and row.ip_hash and row.used_at is None
        assert row.expires_at - row.created_at == timedelta(minutes=30)

        r = await anon.post(CHECK, json={"token": token})
        assert r.status_code == 200 and r.json() == {"valid": True, "email": password_reset.mask_email(email)}
        r = await anon.post(RESET, json={"token": token, "password": "short"})
        assert r.status_code == 422 and r.json()["error"]["details"]["reason"] == "too_short"
        r = await anon.post(RESET, json={"token": token, "password": PASSWORD})
        assert r.status_code == 422 and r.json()["error"]["details"]["reason"] == "same_as_current"
        r = await anon.post(RESET, json={"token": token, "password": NEW_PASSWORD})
        assert r.status_code == 200 and r.json() == {"reset": True}
        assert "gh_session" not in r.cookies  # no session is created: sign in again
        assert [m[0] for m in mails] == ["reset", "changed"] and "token=" not in mails[1][2]

        assert (await client.get("/api/v1/auth/me")).status_code == 401
        assert (await laptop.get("/api/v1/auth/me")).status_code == 401
        assert (await half.post("/api/v1/auth/2fa/verify", json={"code": "123456"})).status_code == 401

        # single use
        for path, body in (
            (CHECK, {"token": token}),
            (RESET, {"token": token, "password": "yet-another-Phrase-31"}),
        ):
            r = await anon.post(path, json=body)
            assert r.status_code == 404 and r.json()["error"]["code"] == "password_reset_invalid"

    async with new_client("198.51.100.123") as fresh:
        old = await fresh.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
        assert old.status_code == 401
        r = await fresh.post("/api/v1/auth/login", json={"email": email, "password": NEW_PASSWORD})
        assert r.status_code == 200 and r.json()["mfa"] == "required"  # two-factor unchanged
        assert (await fresh.get("/api/v1/auth/sessions")).status_code == 403  # not signed in yet
        await redis.delete(f"gh:totp:last:{user.id}")
        r = await fresh.post("/api/v1/auth/2fa/verify", json={"code": pyotp.TOTP(secret).now()})
        assert r.status_code == 200
        assert (await fresh.get("/api/v1/auth/me")).json()["password_changed_at"] is not None

    rows = await _audit(str(user.id))
    actions = [r.action for r in rows]
    assert "auth.password_reset_requested" in actions and actions.count("auth.password_reset") == 1
    assert all(token not in json.dumps(r.metadata_ or {}) for r in rows)
    done = next(r for r in rows if r.action == "auth.password_reset")
    assert (done.metadata_ or {})["via"] == "self"


async def test_no_account_disabled_or_password_less_get_the_same_answer_and_nothing(
    mails: list[Mail],
) -> None:
    async with new_client("198.51.100.124") as owner:
        disabled, _ = await signed_in(owner)
    async with db_session(DbContext.system()) as session:
        await session.execute(
            update(User).where(User.email == disabled).values(disabled_at=datetime.now(UTC))
        )
        no_password = f"direct-{uuid.uuid4().hex[:8]}@example.com"
        session.add(User(email=no_password, password_hash="!unset:customer-invite", role="user"))
    async with new_client("198.51.100.125") as anon:
        answers = [
            await anon.post(FORGOT, json={"email": e})
            for e in (f"nobody-{uuid.uuid4().hex[:8]}@example.com", disabled, no_password)
        ]
    assert {(r.status_code, r.text) for r in answers} == {(202, '{"accepted":true}')}
    assert mails == []


async def test_expired_and_replaced_links_are_refused(client: httpx.AsyncClient, mails: list[Mail]) -> None:
    async with new_client("198.51.100.126") as owner:
        email, _ = await signed_in(owner)
    await client.post(FORGOT, json={"email": email})
    await client.post(FORGOT, json={"email": email})
    first, second = _resets(mails, email)
    r = await client.post(CHECK, json={"token": first})  # a newer link replaced it
    assert r.status_code == 404 and r.json()["error"]["code"] == "password_reset_invalid"
    assert (await client.post(CHECK, json={"token": second})).status_code == 200
    async with db_session(DbContext.system()) as session:
        await session.execute(
            update(PasswordReset)
            .where(PasswordReset.token_hash == password_reset.token_hash(second))
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    for path, body in ((CHECK, {"token": second}), (RESET, {"token": second, "password": NEW_PASSWORD})):
        r = await client.post(path, json=body)
        assert r.status_code == 404 and r.json()["error"]["code"] == "password_reset_invalid"
    for bogus in ("ghpw_" + "a" * 43, "ghc_" + "a" * 43):
        assert (await client.post(CHECK, json={"token": bogus})).status_code == 404


async def test_rate_limits(mails: list[Mail]) -> None:
    async with new_client("198.51.100.127") as owner:
        email, _ = await signed_in(owner)
    async with new_client("198.51.100.128") as one:
        codes = [(await one.post(FORGOT, json={"email": email})).status_code for _ in range(5)]
    assert codes == [202] * 5  # over the per-address limit: still 202, but nothing more is sent
    assert len(_resets(mails, email)) == password_reset.FORGOT_EMAIL_LIMIT
    async with new_client("198.51.100.129") as flood:
        codes = [
            (await flood.post(FORGOT, json={"email": f"n{i}-{uuid.uuid4().hex[:6]}@example.com"})).status_code
            for i in range(password_reset.FORGOT_IP_LIMIT + 1)
        ]
        assert codes[:-1] == [202] * password_reset.FORGOT_IP_LIMIT and codes[-1] == 429
        codes = [
            (await flood.post(CHECK, json={"token": "ghpw_" + "b" * 43})).status_code
            for _ in range(password_reset.TOKEN_IP_LIMIT + 1)
        ]
        assert codes[:-1] == [404] * password_reset.TOKEN_IP_LIMIT and codes[-1] == 429


async def test_admin_sends_a_reset_link_it_never_sees(
    client: httpx.AsyncClient, mails: list[Mail], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "smtp_host", "smtp.test.invalid")
    admin = await make_admin(client)
    admin_id = (await _user(admin)).id
    async with new_client("198.51.100.130") as customer:
        email, _ = await signed_in(customer)
        user_id = (await _user(email)).id
        url = f"{CUSTOMERS}/{user_id}/password-reset"
        assert (await client.post(url, json={})).status_code == 422  # a reason is required
        assert (await client.post(url, json={"reason": "  "})).status_code == 422
        r = await client.post(url, json={"reason": "customer lost access, ticket 42"})
        assert r.status_code == 200, r.text
        assert r.json()["sessions_ended"] >= 1 and "ghpw_" not in r.text
        assert (await customer.get("/api/v1/auth/me")).status_code == 401  # sessions end now
    (token,) = _resets(mails, email)
    async with db_session(DbContext.system()) as session:
        row = (
            await session.execute(select(PasswordReset).where(PasswordReset.user_id == user_id))
        ).scalar_one()
    assert row.requested_by == admin_id
    async with new_client("198.51.100.131") as anon:
        assert (await anon.post(RESET, json={"token": token, "password": NEW_PASSWORD})).status_code == 200
        r = await anon.post("/api/v1/auth/login", json={"email": email, "password": NEW_PASSWORD})
        assert r.status_code == 200 and r.json()["mfa"] == "required"

    rows = await _audit(str(user_id))
    sent = next(r for r in rows if r.action == "tenant.password_reset_sent")
    assert (
        sent.actor == f"admin:{admin_id}"
        and (sent.metadata_ or {})["reason"] == "customer lost access, ticket 42"
    )
    assert (next(r for r in rows if r.action == "auth.password_reset").metadata_ or {})["via"] == "admin"
    assert all(token not in json.dumps(r.metadata_ or {}) for r in rows)

    # never on yourself
    r = await client.post(f"{CUSTOMERS}/{admin_id}/password-reset", json={"reason": "my own"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "cannot_reset_own_password"
    # an account without a password gets the set-password link instead
    r = await client.post(
        CUSTOMERS, json={"email": f"direct-{uuid.uuid4().hex[:8]}@example.com", "mode": "direct"}
    )
    assert r.status_code == 201, r.text
    r = await client.post(
        f"{CUSTOMERS}/{r.json()['customer_id']}/password-reset", json={"reason": "no password"}
    )
    assert r.status_code == 409 and r.json()["error"]["code"] == "password_not_set"
    # no e-mail configured: refused (the link is never shown instead)
    monkeypatch.setattr(get_settings(), "smtp_host", "")
    r = await client.post(url, json={"reason": "again"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "email_not_configured"
    assert len(_resets(mails, email)) == 1


async def test_admin_reset_with_the_queue_down_changes_nothing(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The e-mail is queued before the commit: a queue outage leaves no link row, no audit line,
    and the customer still signed in."""
    monkeypatch.setattr(get_settings(), "smtp_host", "smtp.test.invalid")

    async def queue_down(email: str, link: str, locale: str) -> None:
        raise ConnectionError("queue unavailable")

    monkeypatch.setattr(jobs, "enqueue_password_reset", queue_down)
    await make_admin(client)
    async with new_client("198.51.100.134") as customer:
        email, _ = await signed_in(customer)
        user_id = (await _user(email)).id
        r = await client.post(f"{CUSTOMERS}/{user_id}/password-reset", json={"reason": "ticket 43"})
        assert r.status_code == 503 and r.json()["error"]["code"] == "mail_unavailable"
        assert (await customer.get("/api/v1/auth/me")).status_code == 200
    async with db_session(DbContext.system()) as session:
        rows = await session.execute(select(PasswordReset).where(PasswordReset.user_id == user_id))
        assert rows.scalars().all() == []
    assert not [r for r in await _audit(str(user_id)) if r.action == "tenant.password_reset_sent"]


async def test_an_admin_resets_their_own_password_and_still_needs_two_factor(
    client: httpx.AsyncClient, mails: list[Mail]
) -> None:
    admin = await make_admin(client)
    admin_id = (await _user(admin)).id
    async with new_client("198.51.100.140") as anon:
        assert (await anon.post(FORGOT, json={"email": admin})).status_code == 202
        (token,) = _resets(mails, admin)
        assert (await anon.post(RESET, json={"token": token, "password": NEW_PASSWORD})).status_code == 200
        r = await anon.post("/api/v1/auth/login", json={"email": admin, "password": NEW_PASSWORD})
        assert r.status_code == 200 and r.json()["mfa"] == "required"  # the reset never skips 2FA
        assert (await anon.get("/api/v1/admin/me")).status_code in (401, 403, 404)  # pre-2FA token
    assert (await client.get("/api/v1/auth/me")).status_code == 401  # the old session ended
    rows = await _audit(str(admin_id))
    asked = next(r for r in rows if r.action == "auth.admin_password_reset_requested")
    assert (asked.metadata_ or {})["admin_role"] == "super_admin"
    done = next(r for r in rows if r.action == "auth.password_reset")
    assert (done.metadata_ or {})["role"] == "admin"
    assert all(token not in json.dumps(r.metadata_ or {}) for r in rows)


async def test_an_admin_without_two_factor_gets_no_link(client: httpx.AsyncClient, mails: list[Mail]) -> None:
    admin = await make_admin(client)
    async with db_session(DbContext.system()) as session:
        await session.execute(update(User).where(User.email == admin).values(totp_enabled=False))
    async with new_client("198.51.100.141") as anon:
        assert (await anon.post(FORGOT, json={"email": admin})).status_code == 202  # same answer
    assert _resets(mails, admin) == []


async def test_roles_without_tenants_manage_cannot_send_a_reset(
    client: httpx.AsyncClient, mails: list[Mail], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "smtp_host", "smtp.test.invalid")
    support = await make_admin(client)
    async with db_session(DbContext.system()) as session:
        await session.execute(update(User).where(User.email == support).values(admin_role="support"))
    async with new_client("198.51.100.132") as customer:
        email, _ = await signed_in(customer)
    r = await client.post(f"{CUSTOMERS}/{(await _user(email)).id}/password-reset", json={"reason": "please"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "permission_denied"
    async with new_client("198.51.100.133") as plain:
        await signed_in(plain)
        r = await plain.post(
            f"{CUSTOMERS}/{(await _user(email)).id}/password-reset", json={"reason": "please"}
        )
        assert r.status_code == 404
    assert mails == []


async def test_password_change_keeps_this_device_and_refuses_earlier_tokens(
    client: httpx.AsyncClient, redis: Redis
) -> None:
    email, secret = await signed_in(client)
    user = await _user(email)
    before = client.cookies.get("gh_session")
    async with new_client("198.51.100.134") as half:
        assert (
            await half.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
        ).status_code == 200
        await asyncio.sleep(1.1)  # the cut-off has one-second resolution (JWT iat)
        await redis.delete(f"gh:totp:last:{user.id}")
        r = await client.post(
            "/api/v1/auth/password",
            json={
                "current_password": PASSWORD,
                "new_password": NEW_PASSWORD,
                "code": pyotp.TOTP(secret).now(),
            },
        )
        assert r.status_code == 200, r.text
        assert (await client.get("/api/v1/auth/me")).status_code == 200  # this device stays
        assert client.cookies.get("gh_session") != before  # with a fresh session
        assert (await half.post("/api/v1/auth/2fa/verify", json={"code": "123456"})).status_code == 401
    assert before
    async with new_client("198.51.100.135") as stale:
        r = await stale.get("/api/v1/auth/me", headers={"Cookie": f"gh_session={before}"})
        assert r.status_code == 401  # the replaced token
    listed = (await client.get("/api/v1/auth/sessions")).json()
    assert len(listed) == 1  # the replaced session is gone from the list
