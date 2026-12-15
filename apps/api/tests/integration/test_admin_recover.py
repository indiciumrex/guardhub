"""Break-glass recovery of a super-admin who lost password AND two-factor (admin/recover.py):
operator CLI only, refused while another super-admin can sign in, clears two-factor, mails a
reset link to the account only (never printed), ends sessions, audited, once a day."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime

import httpx
import pyotp
import pytest
from sqlalchemy import select, update

from guardhub_api.admin import recover
from guardhub_api.config import get_settings
from guardhub_api.db.models import AuditLog, User
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.jobs import client as jobs

from .conftest import new_client
from .test_active import make_admin

NEW_PASSWORD = "another-Long-passphrase-77"
REASON = "lost phone and password, ticket 7, identity checked by call"


@pytest.fixture
def mails(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    sent: list[tuple[str, str]] = []

    async def reset_job(email: str, link: str, locale: str) -> None:
        sent.append((email, link))

    async def changed_job(email: str, forgot_link: str, locale: str) -> None:
        pass

    monkeypatch.setattr(jobs, "enqueue_password_reset", reset_job)
    monkeypatch.setattr(jobs, "enqueue_password_changed", changed_job)
    monkeypatch.setattr(get_settings(), "smtp_host", "smtp.test.invalid")
    return sent


@pytest.fixture
async def sole_super_admin() -> AsyncIterator[None]:
    """Other tests' super-admins are set aside for this test (the CLI needs to be the last way in)."""
    now = datetime.now(UTC)
    async with db_session(DbContext.system()) as session:
        others = (
            (
                await session.execute(
                    select(User.id).where(User.admin_role == "super_admin", User.disabled_at.is_(None))
                )
            )
            .scalars()
            .all()
        )
        if others:
            await session.execute(update(User).where(User.id.in_(others)).values(disabled_at=now))
    yield
    if others:
        async with db_session(DbContext.system()) as session:
            await session.execute(update(User).where(User.id.in_(others)).values(disabled_at=None))


async def _user(email: str) -> User:
    async with db_session(DbContext.system()) as session:
        return (await session.execute(select(User).where(User.email == email))).scalar_one()


async def _recover(email: str, **kw: str) -> str:
    args = {"confirm": email, "operator": "founder", "reason": REASON, **kw}
    return await recover.recover_super_admin(email, **args)


async def test_refused_while_another_super_admin_can_sign_in(
    client: httpx.AsyncClient, mails: list[tuple[str, str]]
) -> None:
    target = await make_admin(client)
    async with new_client("198.51.100.150") as other:
        await make_admin(other)
    with pytest.raises(recover.RefusedError, match="another super-admin"):
        await _recover(target)
    assert mails == [] and (await _user(target)).totp_enabled


async def test_input_is_checked(
    client: httpx.AsyncClient, mails: list[tuple[str, str]], sole_super_admin: None
) -> None:
    target = await make_admin(client)
    for kw, match in (
        ({"confirm": "someone@example.com"}, "--confirm"),
        ({"reason": "short"}, "--reason"),
        ({"operator": ""}, "--operator"),
    ):
        with pytest.raises(recover.RefusedError, match=match):
            await _recover(target, **kw)
    with pytest.raises(recover.RefusedError, match="no super-admin"):
        await _recover("nobody@example.com")
    assert mails == []


async def test_last_super_admin_recovers_and_must_enrol_two_factor_again(
    client: httpx.AsyncClient, mails: list[tuple[str, str]], sole_super_admin: None
) -> None:
    target = await make_admin(client)
    out = await _recover(target.upper())
    assert "ghpw_" not in out and target not in out  # masked address, never the link
    ((to, link),) = mails
    assert to == target
    token = link.split("token=", 1)[1]
    user = await _user(target)
    assert not user.totp_enabled and user.totp_secret is None
    assert (await client.get("/api/v1/auth/me")).status_code == 401  # sessions ended

    async with new_client("198.51.100.151") as person:
        r = await person.post("/api/v1/auth/password/reset", json={"token": token, "password": NEW_PASSWORD})
        assert r.status_code == 200
        r = await person.post("/api/v1/auth/login", json={"email": target, "password": NEW_PASSWORD})
        assert r.status_code == 200 and r.json()["mfa"] == "setup_required"  # no access without 2FA
        assert (await person.get("/api/v1/admin/me")).status_code in (401, 403, 404)
        secret = (await person.post("/api/v1/auth/2fa/setup")).json()["secret"]
        r = await person.post("/api/v1/auth/2fa/verify", json={"code": pyotp.TOTP(secret).now()})
        assert r.status_code == 200
        assert (await person.get("/api/v1/admin/me")).status_code == 200

    async with db_session(DbContext.system()) as session:
        row = (
            await session.execute(
                select(AuditLog).where(
                    AuditLog.target == str(user.id), AuditLog.action == "admin.break_glass_recovery"
                )
            )
        ).scalar_one()
    assert row.actor == "operator:cli"
    assert (row.metadata_ or {})["operator"] == "founder" and (row.metadata_ or {})["reason"] == REASON
    assert token not in str(row.metadata_)

    with pytest.raises(recover.RefusedError, match="24 hours"):  # once a day
        await _recover(target)
