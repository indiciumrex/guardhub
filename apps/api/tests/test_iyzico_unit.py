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
