"""iyzico API client (sandbox first). Subscriptions: billing/iyzico_subscriptions.py. Charging stays OFF.

Auth is iyzico's IYZWSv2 scheme, per request:
  randomKey  = a fresh nonce (milliseconds + random hex), also sent as `x-iyzi-rnd`
  signature  = hex(HMAC-SHA256(secretKey, randomKey + uriPath + requestBody))
  header     = "IYZWSv2 " + base64("apiKey:<apiKey>&randomKey:<randomKey>&signature:<signature>")
The request body is the exact JSON bytes that are signed and sent.

Safety:
- Keys come only from the server's environment (IYZICO_API_KEY / IYZICO_SECRET_KEY, SecretStr);
  they never appear in logs, errors, reprs or responses. Only the HTTP status and iyzico's
  `status` / `errorCode` are logged.
- The base URL must be https on an iyzico API host (sandbox or live); anything else is refused
  before a request is made. IYZICO_BASE_URL defaults to the sandbox.
- TLS 1.2 is the floor (certificate and host verification stay on).
- The API reaches iyzico only through `billing-egress` (BILLING_EGRESS_PROXY, ADR-0010): a
  CONNECT-only proxy whose allowlist is sandbox-api.iyzipay.com alone, on networks that only `api`
  shares (never the scanner). TLS stays end to end; the proxy never sees keys or bodies.

Connection check (sandbox only, read-only BIN lookup):
  python -m guardhub_api.billing.iyzico
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import ssl
import sys
import time
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx
from pydantic import SecretStr

from guardhub_api.config import get_settings

log = logging.getLogger(__name__)

SANDBOX_HOST = "sandbox-api.iyzipay.com"
LIVE_HOST = "api.iyzipay.com"
ALLOWED_HOSTS = frozenset({SANDBOX_HOST, LIVE_HOST})
BIN_CHECK_PATH = "/payment/bin/check"
# Subscription API (v2). A path segment taken from outside (a token or reference code) must match
# REF_RE before it is put into a path: never a slash, a dot or a query.
PRODUCTS_PATH = "/v2/subscription/products"
CHECKOUT_INIT_PATH = "/v2/subscription/checkoutform/initialize"
REF_RE = re.compile(r"[A-Za-z0-9-]{8,64}")


class IyzicoConfigError(ValueError):
    """The client is not configured, or its base URL is not an iyzico API host."""


def signature(secret_key: str, random_key: str, uri_path: str, body: str) -> str:
    """hex(HMAC-SHA256(secret, randomKey + uriPath + body)): the IYZWSv2 signature."""
    msg = (random_key + uri_path + body).encode()
    return hmac.new(secret_key.encode(), msg, hashlib.sha256).hexdigest()


def authorization(api_key: str, secret_key: str, random_key: str, uri_path: str, body: str) -> str:
    """The Authorization header value for one request."""
    sig = signature(secret_key, random_key, uri_path, body)
    raw = f"apiKey:{api_key}&randomKey:{random_key}&signature:{sig}"
    return "IYZWSv2 " + base64.b64encode(raw.encode()).decode()


def new_random_key() -> str:
    return f"{int(time.time() * 1000)}{secrets.token_hex(8)}"


def tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def checked_base_url(url: str) -> str:
    parts = urlsplit(url.strip())
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS or parts.port not in (None, 443):
        raise IyzicoConfigError(
            "IYZICO_BASE_URL must be https://sandbox-api.iyzipay.com or https://api.iyzipay.com"
        )
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username or parts.password:
        raise IyzicoConfigError("IYZICO_BASE_URL must be the bare API origin")
    return f"https://{parts.hostname}"


@dataclass(frozen=True, slots=True)
class IyzicoResult:
    http_status: int
    data: dict[str, Any] = field(repr=False)

    @property
    def ok(self) -> bool:
        # iyzico answers a create (product, pricing plan) with 201 Created, the rest with 200
        return 200 <= self.http_status < 300 and self.data.get("status") == "success"

    @property
    def error_code(self) -> str | None:
        code = self.data.get("errorCode")
        return str(code) if code is not None else None


class IyzicoClient:
    def __init__(
        self,
        api_key: SecretStr,
        secret_key: SecretStr,
        base_url: str,
        *,
        proxy: str | None = None,
        timeout: float = 15.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not api_key.get_secret_value() or not secret_key.get_secret_value():
            raise IyzicoConfigError("IYZICO_API_KEY and IYZICO_SECRET_KEY must be set")
        self._api_key = api_key
        self._secret_key = secret_key
        self.base_url = checked_base_url(base_url)
        self._proxy = proxy or None
        self._timeout = timeout
        self._transport = transport

    def __repr__(self) -> str:  # never the keys
        return f"IyzicoClient(base_url={self.base_url!r}, sandbox={self.is_sandbox})"

    @property
    def is_sandbox(self) -> bool:
        return urlsplit(self.base_url).hostname == SANDBOX_HOST

    @classmethod
    def from_settings(cls) -> IyzicoClient:
        s = get_settings()
        return cls(
            s.iyzico_api_key,
            s.iyzico_secret_key,
            s.iyzico_base_url,
            proxy=s.billing_egress_proxy or None,
        )

    def _headers(self, path: str, body: str) -> dict[str, str]:
        rnd = new_random_key()
        return {
            "Authorization": authorization(
                self._api_key.get_secret_value(), self._secret_key.get_secret_value(), rnd, path, body
            ),
            "x-iyzi-rnd": rnd,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    async def post(self, path: str, payload: dict[str, Any], *, label: str | None = None) -> IyzicoResult:
        return await self._request("POST", path, payload, label=label)

    async def get(self, path: str, *, label: str | None = None) -> IyzicoResult:
        return await self._request("GET", path, None, label=label)

    async def _request(
        self, method: str, path: str, payload: dict[str, Any] | None, *, label: str | None
    ) -> IyzicoResult:
        """One signed call. `label` is what the log shows instead of the path (a path may hold a
        checkout token). GET calls sign an empty body."""
        body = "" if payload is None else json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        kwargs: dict[str, Any] = {"timeout": self._timeout}
        if self._transport is not None:
            kwargs["transport"] = self._transport
        else:
            kwargs["verify"] = tls_context()
            kwargs["proxy"] = self._proxy
        async with httpx.AsyncClient(**kwargs) as client:
            headers = self._headers(path, body)
            if method == "GET":
                headers.pop("Content-Type")
            r = await client.request(
                method, self.base_url + path, content=body.encode() or None, headers=headers
            )
        try:
            data = r.json()
        except ValueError:
            data = {}
        result = IyzicoResult(r.status_code, data if isinstance(data, dict) else {})
        log.info(
            "iyzico_call",
            extra={
                "path": label or path,
                "http_status": r.status_code,
                "status": result.data.get("status"),
                "error_code": result.error_code,
            },
        )
        return result

    async def bin_check(self, bin_number: str, *, locale: str = "tr") -> IyzicoResult:
        """Read-only card BIN lookup: the cheapest call that proves auth works."""
        if not (bin_number.isdigit() and 6 <= len(bin_number) <= 8):
            raise ValueError("bin_number must be 6-8 digits")
        return await self.post(
            BIN_CHECK_PATH,
            {"locale": locale, "conversationId": f"gh-{uuid.uuid4().hex[:12]}", "binNumber": bin_number},
        )

    # ---- subscriptions (v2) ----

    async def list_products(self) -> IyzicoResult:
        """The merchant's subscription products with their pricing plans (iyzico's first page)."""
        return await self.get(PRODUCTS_PATH)

    async def create_product(self, name: str, description: str) -> IyzicoResult:
        return await self.post(
            PRODUCTS_PATH,
            {"locale": "en", "conversationId": _conversation(), "name": name, "description": description},
        )

    async def create_pricing_plan(
        self,
        product_ref: str,
        *,
        name: str,
        price: str,
        currency: str = "TRY",
        interval: str = "MONTHLY",
        interval_count: int = 1,
    ) -> IyzicoResult:
        path = f"{PRODUCTS_PATH}/{_ref(product_ref)}/pricing-plans"
        return await self.post(
            path,
            {
                "locale": "en",
                "conversationId": _conversation(),
                "name": name,
                "price": price,
                "currencyCode": currency,
                "paymentInterval": interval,
                "paymentIntervalCount": interval_count,
                "planPaymentType": "RECURRING",
            },
            label=f"{PRODUCTS_PATH}/{{product}}/pricing-plans",
        )

    async def checkout_initialize(self, payload: dict[str, Any]) -> IyzicoResult:
        """The hosted Subscription Checkout Form: iyzico collects the card, GuardHub never sees it."""
        return await self.post(CHECKOUT_INIT_PATH, payload)

    async def checkout_result(self, token: str) -> IyzicoResult:
        return await self.get(
            f"/v2/subscription/checkoutform/{_ref(token)}", label="/v2/subscription/checkoutform/{token}"
        )

    async def get_subscription(self, reference_code: str) -> IyzicoResult:
        return await self.get(
            f"/v2/subscription/subscriptions/{_ref(reference_code)}",
            label="/v2/subscription/subscriptions/{ref}",
        )

    async def cancel_subscription(self, reference_code: str) -> IyzicoResult:
        return await self.post(
            f"/v2/subscription/subscriptions/{_ref(reference_code)}/cancel",
            {"locale": "en", "conversationId": _conversation()},
            label="/v2/subscription/subscriptions/{ref}/cancel",
        )


def _conversation() -> str:
    return f"gh-{uuid.uuid4().hex[:16]}"


def _ref(value: str) -> str:
    if not REF_RE.fullmatch(value):
        raise ValueError("not an iyzico token or reference code")
    return value


def subscription_webhook_signature(  # noqa: PLR0917 (iyzico's field order, kept explicit)
    merchant_id: str,
    secret_key: str,
    event_type: str,
    subscription_ref: str,
    order_ref: str,
    customer_ref: str,
) -> str:
    """X-IYZ-SIGNATURE-V3 for subscription notifications (docs.iyzico.com, advanced/webhook):
    hex(HMAC-SHA256(secretKey, merchantId + secretKey + iyziEventType + subscriptionReferenceCode
    + orderReferenceCode + customerReferenceCode)). Only an extra layer: state always comes from a
    server-to-server re-fetch, never from the notification body."""
    msg = merchant_id + secret_key + event_type + subscription_ref + order_ref + customer_ref
    return hmac.new(secret_key.encode(), msg.encode(), hashlib.sha256).hexdigest()


async def _probe() -> int:
    client = IyzicoClient.from_settings()
    if not client.is_sandbox:
        print("refusing: the connection check runs against the sandbox only", file=sys.stderr)
        return 2
    res = await client.bin_check("554960")
    safe = {k: res.data.get(k) for k in ("status", "errorCode", "errorMessage", "cardType", "bankName")}
    print(
        json.dumps({"base_url": client.base_url, "http_status": res.http_status, **safe}, ensure_ascii=False)
    )
    return 0 if res.ok else 1


if __name__ == "__main__":  # pragma: no cover
    import asyncio

    raise SystemExit(asyncio.run(_probe()))
