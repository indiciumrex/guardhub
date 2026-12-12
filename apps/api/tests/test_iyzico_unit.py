"""iyzico client skeleton: IYZWSv2 signing, host allowlist, TLS floor, no secret leaks."""

from __future__ import annotations

import base64
import json
import logging
import ssl

import httpx
import pytest
from pydantic import SecretStr

from guardhub_api.billing import iyzico
from guardhub_api.billing.iyzico import IyzicoClient, IyzicoConfigError

BODY = '{"locale":"tr","binNumber":"554960"}'
# openssl dgst -sha256 -hmac test-secret over "rnd123" + "/payment/bin/check" + BODY
EXPECTED_SIG = "b306ade92489d7aab98f5a0f9bdbdc2a05b7583cf2444e88eec6e2830a2420fd"

API = "sandbox-api-key-for-tests"
SECRET = "sandbox-secret-key-for-tests"


def test_signature_matches_an_independent_hmac() -> None:
    assert iyzico.signature("test-secret", "rnd123", "/payment/bin/check", BODY) == EXPECTED_SIG


def test_authorization_header_format() -> None:
    value = iyzico.authorization("test-api", "test-secret", "rnd123", "/payment/bin/check", BODY)
    scheme, encoded = value.split(" ", 1)
    assert scheme == "IYZWSv2"
    assert base64.b64decode(encoded).decode() == (
        f"apiKey:test-api&randomKey:rnd123&signature:{EXPECTED_SIG}"
    )


@pytest.mark.parametrize(
    "url",
    [
        "http://sandbox-api.iyzipay.com",
        "https://sandbox-api.iyzipay.com.evil.example",
        "https://evil.example",
        "https://sandbox-api.iyzipay.com:8443",
        "https://sandbox-api.iyzipay.com/payment",
        "https://user:pw@sandbox-api.iyzipay.com",
    ],
)
def test_base_url_must_be_an_iyzico_api_origin(url: str) -> None:
    with pytest.raises(IyzicoConfigError):
        iyzico.checked_base_url(url)


def test_sandbox_and_live_origins_are_accepted() -> None:
    assert iyzico.checked_base_url("https://sandbox-api.iyzipay.com/") == "https://sandbox-api.iyzipay.com"
    assert iyzico.checked_base_url("https://api.iyzipay.com") == "https://api.iyzipay.com"


def test_missing_keys_refuse_to_build() -> None:
    with pytest.raises(IyzicoConfigError):
        IyzicoClient(SecretStr(""), SecretStr(SECRET), "https://sandbox-api.iyzipay.com")


def test_tls_floor_is_1_2() -> None:
    ctx = iyzico.tls_context()
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


async def test_bin_check_signs_the_exact_body_and_never_leaks_keys(
    caplog: pytest.LogCaptureFixture,
) -> None:
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode()
        rnd = request.headers["x-iyzi-rnd"]
        seen["url"] = str(request.url)
        seen["auth_ok"] = request.headers["Authorization"] == iyzico.authorization(
            API, SECRET, rnd, iyzico.BIN_CHECK_PATH, body
        )
        seen["body"] = json.loads(body)
        return httpx.Response(200, json={"status": "success", "binNumber": "554960"})

    client = IyzicoClient(
        SecretStr(API),
        SecretStr(SECRET),
        "https://sandbox-api.iyzipay.com",
        transport=httpx.MockTransport(handler),
    )
    caplog.set_level(logging.DEBUG)
    res = await client.bin_check("554960")

    assert res.ok
    assert seen["url"] == "https://sandbox-api.iyzipay.com/payment/bin/check"
    assert seen["auth_ok"] is True
    assert seen["body"]["binNumber"] == "554960"
    rendered = repr(client) + repr(res) + caplog.text + " ".join(str(r.__dict__) for r in caplog.records)
    assert API not in rendered and SECRET not in rendered


async def test_auth_failure_is_reported_not_raised() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "failure", "errorCode": "1001", "errorMessage": "x"})

    client = IyzicoClient(
        SecretStr(API),
        SecretStr(SECRET),
        "https://sandbox-api.iyzipay.com",
        transport=httpx.MockTransport(handler),
    )
    res = await client.bin_check("554960")
    assert not res.ok and res.error_code == "1001"


def test_bin_number_is_validated() -> None:
    client = IyzicoClient(SecretStr(API), SecretStr(SECRET), "https://sandbox-api.iyzipay.com")
    with pytest.raises(ValueError):
        import asyncio

        asyncio.run(client.bin_check("55496x"))


# ---- subscriptions (v2) ----


def test_subscription_webhook_signature_matches_an_independent_openssl_vector() -> None:
    # printf '%s' "3440030test-secretsubscription.order.successsub-ref-0001order-ref-0001cust-ref-0001" \
    #   | openssl dgst -sha256 -hmac "test-secret"
    assert (
        iyzico.subscription_webhook_signature(
            "3440030",
            "test-secret",
            "subscription.order.success",
            "sub-ref-0001",
            "order-ref-0001",
            "cust-ref-0001",
        )
        == "36d931a318f69d8b3ad7e13f549aa2abf73e3a705e4d720708aaa3b36b70cc71"
    )


async def test_get_signs_an_empty_body_and_paths_take_only_reference_codes() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"status": "success", "data": {"subscriptionStatus": "ACTIVE"}})

    client = iyzico.IyzicoClient(
        SecretStr("k-test"), SecretStr("s-test"), "https://sandbox-api.iyzipay.com",
        transport=httpx.MockTransport(handler),
    )  # fmt: skip
    res = await client.get_subscription("ea0362e2-a1c4-4fda-89f0-3758a5c20a28")
    assert res.ok and seen[0].method == "GET" and seen[0].content == b""
    path = "/v2/subscription/subscriptions/ea0362e2-a1c4-4fda-89f0-3758a5c20a28"
    rnd = seen[0].headers["x-iyzi-rnd"]
    raw = base64.b64decode(seen[0].headers["authorization"].removeprefix("IYZWSv2 ")).decode()
    assert raw.endswith("signature:" + iyzico.signature("s-test", rnd, path, ""))
    for bad in ("../x", "a/b-12345678", "short", "ref?x=1-12345678", ""):
        with pytest.raises(ValueError):
            await client.get_subscription(bad)
    assert len(seen) == 1


def test_status_mapping() -> None:
    from guardhub_api.billing import iyzico_subscriptions as subs

    assert {k: subs.map_status(k) for k in ("ACTIVE", "PENDING", "UNPAID", "CANCELED", "EXPIRED", "UPGRADED")} == {
        "ACTIVE": "active", "PENDING": "pending", "UNPAID": "past_due",
        "CANCELED": "canceled", "EXPIRED": "expired", "UPGRADED": "upgraded",
    }  # fmt: skip
    assert subs.map_status("SOMETHING") is None


async def test_created_201_is_success() -> None:
    """iyzico answers a create with 201 Created; that is a success, not a failure."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, json={"status": "success", "data": {"referenceCode": "ref-12345678"}})

    client = IyzicoClient(
        SecretStr(API),
        SecretStr(SECRET),
        "https://sandbox-api.iyzipay.com",
        transport=httpx.MockTransport(handler),
    )
    res = await client.create_product("GuardHub", "test")
    assert res.ok and res.error_code is None
