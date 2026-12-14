"""Password reset helpers (unit): keyed token hash, 30-minute expiry and single use, the masked
e-mail, the reset and "changed" e-mails (en/tr), and the session cut-off after a reset."""

from __future__ import annotations

import time
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import fakeredis
import pytest

from guardhub_api.auth import password_reset, reset_mail, sessions
from guardhub_api.auth.security import decode_session, encode_session, issue_session
from guardhub_api.common.crypto import keyed_hash
from guardhub_api.config import get_settings
from guardhub_api.db.models import PasswordReset, User

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
LINK = "https://guardhub.dev/account/reset-password?token=ghpw_abc"
FORGOT = "https://guardhub.dev/account/forgot-password"


def _row(**over: object) -> PasswordReset:
    row = PasswordReset(
        user_id=uuid.uuid4(),
        token_hash="0" * 64,
        created_at=NOW,
        expires_at=password_reset.expires_at(NOW),
    )
    for k, v in over.items():
        setattr(row, k, v)
    return row


def test_token_hash_is_keyed_and_never_the_token() -> None:
    token = "ghpw_" + "x" * 43
    digest = password_reset.token_hash(token)
    assert digest == keyed_hash(get_settings().hash_pepper.get_secret_value(), token)
    assert len(digest) == 64 and token not in digest
    assert digest != password_reset.token_hash(token + "y")


def test_link_carries_the_token_on_the_reset_page() -> None:
    url = password_reset.link("ghpw_abc")
    assert url.endswith("/account/reset-password?token=ghpw_abc")
    assert password_reset.forgot_link().endswith("/account/forgot-password")


def test_thirty_minutes_and_single_use() -> None:
    assert password_reset.expires_at(NOW) - NOW == timedelta(minutes=30)
    assert password_reset.is_usable(_row(), NOW)
    assert password_reset.is_usable(_row(), NOW + timedelta(minutes=29, seconds=59))
    assert not password_reset.is_usable(_row(), NOW + timedelta(minutes=30))  # expired
    assert not password_reset.is_usable(_row(used_at=NOW), NOW)  # used once
    assert not password_reset.is_usable(_row(revoked_at=NOW), NOW)  # replaced by a newer link


def test_password_less_accounts_are_not_reset() -> None:
    assert password_reset.has_password(User(email="a@x.io", password_hash="$argon2id$v=19$m=65536"))
    assert not password_reset.has_password(User(email="a@x.io", password_hash="!unset:customer-invite"))


@pytest.mark.parametrize(
    ("email", "masked"),
    [("alice@example.com", "a***@example.com"), ("b@x.io", "b***@x.io"), ("broken", "***")],
)
def test_masked_email(email: str, masked: str) -> None:
    assert password_reset.mask_email(email) == masked


def test_reset_mail_english_and_turkish() -> None:
    en = reset_mail.build_reset(LINK, "en")
    assert en.subject == "[GuardHub] Reset your password"
    assert LINK in en.text and "30 minutes" in en.text and "two-factor" in en.text
    tr = reset_mail.build_reset(LINK, "tr-TR")
    assert tr.subject == "[GuardHub] Parolanızı sıfırlayın"
    assert LINK in tr.text and "30 dakika" in tr.text
    assert "\n" not in en.subject and "\n" not in tr.subject


def test_changed_mail_english_and_turkish_has_no_token() -> None:
    en = reset_mail.build_changed(FORGOT, "en")
    assert en.subject == "[GuardHub] Your password was changed"
    assert FORGOT in en.text and "token=" not in en.text
    tr = reset_mail.build_changed(FORGOT, "tr")
    assert tr.subject == "[GuardHub] Parolanız değiştirildi"
    assert FORGOT in tr.text


def test_session_token_keeps_its_issue_time() -> None:
    secret = "test-only-secret-0123456789abcdef0123456789"
    claims = issue_session(user_id=uuid.uuid4(), role="user", mfa=False, ttl_seconds=600)
    assert abs(claims.iat - int(time.time())) <= 1
    decoded = decode_session(secret, encode_session(secret, claims))
    assert decoded is not None and decoded.iat == claims.iat


async def test_tokens_issued_before_a_reset_are_refused() -> None:
    redis = fakeredis.FakeAsyncRedis(decode_responses=True)
    user_id = uuid.uuid4()
    old = issue_session(user_id=user_id, role="user", mfa=True, ttl_seconds=600)
    old = replace(old, iat=old.iat - 5)
    other_account = issue_session(user_id=uuid.uuid4(), role="user", mfa=True, ttl_seconds=600)
    assert await sessions.still_valid(redis, old)

    cutoff = await sessions.invalidate_before(redis, user_id, ttl_seconds=3600)
    assert not await sessions.still_valid(redis, old)
    assert await sessions.still_valid(redis, other_account)
    fresh = issue_session(user_id=user_id, role="user", mfa=True, ttl_seconds=600)
    assert fresh.iat >= cutoff and await sessions.still_valid(redis, fresh)  # the next sign-in works
    assert 0 < await redis.ttl(f"{sessions.NOT_BEFORE}{user_id}") <= 3600

    await redis.set(f"{sessions.REVOKED}{fresh.jti}", "1")
    assert not await sessions.still_valid(redis, fresh)  # revocation still applies
