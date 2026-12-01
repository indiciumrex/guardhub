"""The admin's unit prices for the internal resource estimate (docs/admin/cost.md).

Stored as one platform_settings row (`cost.unit_prices`, no migration). Not a registry tunable:
the value is a small validated object, edited only through PUT /admin/cost/prices
(`config.manage`, audited `cost.prices_changed`). No row = no prices = no money figures anywhere.

This is a resource estimate for running GuardHub, not a price list: nothing here charges,
invoices or bills a customer (taking money is a separate, closed go-live gate).
"""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal, InvalidOperation

from pydantic import BaseModel, Field, field_validator

SETTING_KEY = "cost.unit_prices"
MAX_PRICE = Decimal("1000000")
MAX_PLACES = 6
CENT = Decimal("0.01")


def _price(raw: str | None) -> str | None:
    if raw is None:
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        value = Decimal(text)
    except InvalidOperation as exc:
        raise ValueError("expected a decimal number such as 0.05") from exc
    if not value.is_finite() or value < 0 or value > MAX_PRICE:
        raise ValueError(f"expected 0 to {MAX_PRICE}")
    exponent = value.as_tuple().exponent
    if isinstance(exponent, int) and -exponent > MAX_PLACES:
        raise ValueError(f"at most {MAX_PLACES} decimal places")
    return format(value.normalize(), "f")


class UnitPrices(BaseModel):
    """Unit prices; a missing price means "not set" (that part of the estimate is not shown)."""

    currency: str = Field(default="EUR", pattern=r"^[A-Z]{3}$")
    per_scan_minute: str | None = None  # price of one minute of scan wall-clock time
    per_1k_requests: str | None = None  # price of 1000 recorded active-test requests

    @field_validator("per_scan_minute", "per_1k_requests", mode="before")
    @classmethod
    def _valid(cls, v: object) -> str | None:
        if v is None:
            return None
        if isinstance(v, bool) or not isinstance(v, (str, int, float)):
            raise ValueError("expected a decimal number such as 0.05")
        return _price(str(v))

    @property
    def any_set(self) -> bool:
        return self.per_scan_minute is not None or self.per_1k_requests is not None


def load(raw: object) -> UnitPrices:
    """The stored value, or no prices when the row is missing or no longer valid."""
    if not isinstance(raw, dict):
        return UnitPrices()
    try:
        return UnitPrices.model_validate(raw)
    except ValueError:
        return UnitPrices()


class Estimate(BaseModel):
    """An internal resource estimate in `currency` (strings, rounded to cents). A part is None when
    its unit price is not set, or (requests) when no request count is recorded."""

    currency: str
    scan_time: str | None
    requests: str | None
    total: str


def estimate(prices: UnitPrices, duration_seconds: float, requests_sent: int | None) -> Estimate | None:
    """None when no unit price is set: then no money figure is shown at all."""
    if not prices.any_set:
        return None
    scan_time: Decimal | None = None
    reqs: Decimal | None = None
    if prices.per_scan_minute is not None:
        minutes = Decimal(str(duration_seconds)) / Decimal(60)
        scan_time = minutes * Decimal(prices.per_scan_minute)
    if prices.per_1k_requests is not None and requests_sent is not None:
        reqs = Decimal(requests_sent) / Decimal(1000) * Decimal(prices.per_1k_requests)
    total = (scan_time or Decimal(0)) + (reqs or Decimal(0))
    return Estimate(
        currency=prices.currency,
        scan_time=_money(scan_time),
        requests=_money(reqs),
        total=_money(total) or "0.00",
    )


def _money(v: Decimal | None) -> str | None:
    return None if v is None else format(v.quantize(CENT, rounding=ROUND_HALF_UP), "f")
