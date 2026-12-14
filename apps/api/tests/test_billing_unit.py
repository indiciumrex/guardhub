"""Billing: which plan an account effectively has, when real money can be taken (iyzico only),
where a customer's checkout may open, and the buyer details iyzico requires."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError

from guardhub_api.billing import checkout
from guardhub_api.billing.service import charging_live, checkout_environment, effective_plan
from guardhub_api.config import get_settings
from guardhub_api.db.models import Subscription

KVKK = b"KVKK test notice (not the real text)\n"


def _keys(monkeypatch: pytest.MonkeyPatch, *, live: bool) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "iyzico_api_key", SecretStr("sandbox-api-key-test"))
    monkeypatch.setattr(s, "iyzico_secret_key", SecretStr("sandbox-secret-key-test"))
    monkeypatch.setattr(
        s, "iyzico_base_url", "https://api.iyzipay.com" if live else "https://sandbox-api.iyzipay.com"
    )


def _publish_kvkk(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    s = get_settings()
    (tmp_path / "kvkk-2026-12-14.txt").write_bytes(KVKK)
    monkeypatch.setattr(s, "legal_dir", str(tmp_path))
    monkeypatch.setattr(s, "kvkk_notice_version", "2026-12-14")
    monkeypatch.setattr(s, "kvkk_notice_sha256", hashlib.sha256(KVKK).hexdigest())


def _sub(**kw: object) -> Subscription:
    return Subscription(user_id=uuid.uuid4(), **kw)


def test_effective_plan() -> None:
    now = datetime(2026, 11, 26, tzinfo=UTC)
    assert effective_plan(None, now) == "free"
    assert effective_plan(_sub(plan="pro", status="active"), now) == "pro"
    assert effective_plan(_sub(plan="pro", status="past_due"), now) == "pro"
    assert effective_plan(_sub(plan="pro", status="canceled"), now) == "free"
    assert (
        effective_plan(_sub(plan="pro", status="trialing", trial_ends_at=now + timedelta(days=1)), now)
        == "pro"
    )
    assert (
        effective_plan(_sub(plan="pro", status="trialing", trial_ends_at=now - timedelta(seconds=1)), now)
        == "free"
    )


def test_charging_needs_the_switch_and_live_iyzico_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    s = get_settings()
    assert charging_live() is False  # default: off
    monkeypatch.setattr(s, "billing_charging_enabled", True)
    assert charging_live() is False  # no keys
    _keys(monkeypatch, live=False)
    assert charging_live() is False  # sandbox keys never take money
    _keys(monkeypatch, live=True)
    assert charging_live() is True
    monkeypatch.setattr(s, "billing_charging_enabled", False)
    assert charging_live() is False


def test_checkout_opens_only_with_the_kvkk_notice_and_a_gate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    s = get_settings()
    tester, other = uuid.uuid4(), uuid.uuid4()
    _keys(monkeypatch, live=False)
    monkeypatch.setattr(s, "iyzico_sandbox_checkout_user_ids", f" {tester} ,")
    assert checkout_environment(tester) is None  # no KVKK notice published: nothing opens
    _publish_kvkk(monkeypatch, tmp_path)
    assert checkout_environment(tester) == "sandbox"  # the rehearsal, for listed users only
    assert checkout_environment(other) is None
    _keys(monkeypatch, live=True)
    assert checkout_environment(tester) is None  # live host: the rehearsal list means nothing
    monkeypatch.setattr(s, "billing_charging_enabled", True)
    assert checkout_environment(other) == "live"
    monkeypatch.setattr(s, "kvkk_notice_sha256", "0" * 64)  # the file no longer matches its pin
    assert checkout_environment(other) is None


def test_buyer_details_are_validated_strictly() -> None:
    ok = {
        "first_name": " Ayşe ",
        "last_name": "Yılmaz",
        "identity_number": "10000000146",
        "phone": "0535 000 00 00",
        "address": "Örnek Mah. Test Sok. No: 1",
        "city": "İstanbul",
        "zip_code": "34000",
    }
    buyer = checkout.BuyerDetails.model_validate(ok)
    assert buyer.first_name == "Ayşe" and buyer.phone == "+905350000000"
    for field, bad in (
        ("identity_number", "11111111111"),  # fails the checksum
        ("identity_number", "01234567890"),
        ("phone", "02120000000"),  # a landline
        ("zip_code", "34 000"),
        ("address", "Line\u0000break"),
        ("first_name", ""),
    ):
        with pytest.raises(ValidationError):
            checkout.BuyerDetails.model_validate({**ok, field: bad})


def test_buyer_details_are_sealed_per_tenant(monkeypatch: pytest.MonkeyPatch) -> None:
    buyer = checkout.BuyerDetails(
        first_name="Test",
        last_name="Buyer",
        identity_number="10000000146",
        phone="+905350000000",
        address="Test address 1",
        city="Ankara",
    )
    owner, other = uuid.uuid4(), uuid.uuid4()
    sealed = checkout.seal(owner, buyer)
    assert "10000000146" not in sealed and "Test address" not in sealed
    assert checkout.unseal(owner, sealed) == buyer
    with pytest.raises(ValueError):  # another tenant's id is the wrong associated data
        checkout.unseal(other, sealed)
    customer = checkout.iyzico_customer(buyer, "buyer@example.com")
    assert customer["identityNumber"] == "10000000146" and customer["gsmNumber"] == "+905350000000"
    assert customer["billingAddress"] == customer["shippingAddress"]
    assert "zipCode" not in customer["billingAddress"]  # type: ignore[operator]


def test_the_turkish_kvkk_text_is_shown_only_when_its_own_pin_matches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from guardhub_api.legal import published_kvkk

    _publish_kvkk(monkeypatch, tmp_path)
    tr = b"KVKK test metni (gercek metin degil)\n"
    (tmp_path / "kvkk-2026-12-14.tr.txt").write_bytes(tr)
    en = published_kvkk("tr")
    assert en is not None and en.locale == "en"  # no Turkish pin: the English text is shown
    assert en.text_sha256 == hashlib.sha256(KVKK).hexdigest()
    monkeypatch.setattr(get_settings(), "kvkk_notice_sha256_tr", hashlib.sha256(tr).hexdigest())
    shown = published_kvkk("tr")
    assert shown is not None and shown.locale == "tr" and shown.text_sha256 == hashlib.sha256(tr).hexdigest()
    assert shown.sha256 == hashlib.sha256(KVKK).hexdigest()  # the canonical pin is still the English one
    (tmp_path / "kvkk-2026-12-14.tr.txt").write_bytes(tr + b" ")  # changed after pinning
    fallback = published_kvkk("tr")
    assert fallback is not None and fallback.locale == "en"
