"""Cost & resource aggregation math (docs/admin/cost.md): no I/O, fixed fixture rows."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from guardhub_api.cost import aggregate, prices
from guardhub_api.cost.aggregate import RequestTally, ScanRow

T0 = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)
ACTIVE = frozenset({"active_xss", "active_sqli"})


def _scan(
    *,
    user: uuid.UUID | None = None,
    status: str = "done",
    error: str | None = None,
    checks: tuple[str, ...] = ("tls_cert",),
    failed: tuple[str, ...] = (),
    wait: float | None = 5,
    seconds: float | None = 60,
) -> ScanRow:
    started = T0 + timedelta(seconds=wait) if wait is not None else None
    finished = started + timedelta(seconds=seconds) if started is not None and seconds is not None else None
    return ScanRow(
        id=uuid.uuid4(),
        user_id=user,
        status=status,
        error=error,
        trigger="manual",
        target_url="https://example.com",
        checks=checks,
        failed_checks=failed,
        created_at=T0,
        started_at=started,
        finished_at=finished,
    )


def test_percentile_nearest_rank() -> None:
    assert aggregate.percentile([], 50) is None
    assert aggregate.percentile([7], 95) == 7
    values = list(range(1, 101))  # 1..100
    assert aggregate.percentile(values, 50) == 50
    assert aggregate.percentile(values, 95) == 95
    assert aggregate.percentile(values, 100) == 100
    assert aggregate.percentile([10, 1, 5, 3], 50) == 3  # sorted: 1 3 5 10, rank 2
    assert aggregate.percentile([10, 1, 5, 3], 95) == 10


def test_outcomes_and_durations() -> None:
    assert aggregate.outcome(_scan(status="done")) == "completed"
    assert aggregate.outcome(_scan(status="failed", error="timeout")) == "timed_out"
    assert aggregate.outcome(_scan(status="failed", error="unreachable")) == "failed"
    assert aggregate.outcome(_scan(status="cancelled")) == "cancelled"
    assert aggregate.outcome(_scan(status="queued", wait=None)) == "unfinished"
    assert aggregate.duration_seconds(_scan(seconds=90)) == 90
    assert aggregate.duration_seconds(_scan(status="running", seconds=None)) is None
    assert aggregate.duration_seconds(_scan(wait=None)) is None
    assert aggregate.queue_wait_seconds(_scan(wait=12)) == 12


def test_summarise_counts_time_findings_and_requests() -> None:
    a = _scan(seconds=60)
    b = _scan(seconds=120, checks=("tls_cert", "active_xss"))
    c = _scan(status="failed", error="timeout", seconds=300)
    d = _scan(status="queued", wait=None)
    tally = RequestTally()
    tally.add("active_xss", "sent", 40)
    tally.add("active_xss", "error", 2)  # went out, no answer: still sent
    tally.add("active_xss", "budget", 3)  # refused: never sent
    u = aggregate.summarise([a, b, c, d], {a.id: 2, b.id: 5}, {b.id: tally}, ACTIVE)
    assert (u.scans, u.completed, u.timed_out, u.unfinished, u.failed) == (4, 2, 1, 1, 0)
    assert u.timed_scans == 3
    assert u.duration_total_seconds == 480
    assert u.duration_p50_seconds == 120 and u.duration_p95_seconds == 300
    assert u.queue_wait_p50_seconds == 5
    assert u.findings == 7
    assert u.active_scans == 1 and u.request_logged_scans == 1
    assert u.requests_sent == 42 and u.requests_not_sent == 3


def test_requests_are_not_recorded_rather_than_zero() -> None:
    u = aggregate.summarise([_scan(), _scan()], {}, {}, ACTIVE)
    assert u.requests_sent is None and u.requests_not_sent is None
    assert u.request_logged_scans == 0
    # an active scan whose log is gone (30-day retention) is active but not logged
    u = aggregate.summarise([_scan(checks=("active_sqli",))], {}, {}, ACTIVE)
    assert u.active_scans == 1 and u.requests_sent is None


def test_empty_window() -> None:
    u = aggregate.summarise([], {}, {}, ACTIVE)
    assert u.scans == 0 and u.duration_p50_seconds is None and u.duration_total_seconds == 0


def test_by_tenant_and_per_module() -> None:
    alice, bob = uuid.uuid4(), uuid.uuid4()
    s1 = _scan(user=alice, checks=("tls_cert", "active_xss"), failed=("tls_cert",))
    s2 = _scan(user=alice, checks=("tls_cert",))
    s3 = _scan(user=bob, checks=("security_headers",))
    s4 = _scan(user=None, checks=("tls_cert",))
    groups = aggregate.by_tenant([s1, s2, s3, s4])
    assert {k: len(v) for k, v in groups.items()} == {alice: 2, bob: 1, None: 1}

    tally = RequestTally()
    tally.add("active_xss", "sent", 10)
    tally.add("active_xss", "scope_refused", 1)
    mods = aggregate.per_module(
        [s1, s2, s3, s4],
        {(s1.id, "active_xss"): 1, (s3.id, "security_headers"): 2, (s2.id, "tls_cert"): 1},
        {s1.id: tally},
    )
    by = {m.check_id: m for m in mods}
    assert mods[0].check_id == "tls_cert"  # most runs first
    assert by["tls_cert"].runs == 3 and by["tls_cert"].could_not_run == 1 and by["tls_cert"].findings == 1
    assert by["tls_cert"].requests_sent is None  # passive: not recorded
    assert by["active_xss"].requests_sent == 10 and by["active_xss"].requests_not_sent == 1
    assert by["active_xss"].request_logged_scans == 1 and by["active_xss"].findings == 1
    assert by["security_headers"].findings == 2


def test_no_prices_means_no_money() -> None:
    assert prices.estimate(prices.UnitPrices(), 3600, 1000) is None
    assert prices.load(None).any_set is False
    assert prices.load({"per_scan_minute": "nope"}).any_set is False  # invalid stored value: unset


def test_estimate_math() -> None:
    p = prices.UnitPrices(currency="EUR", per_scan_minute="0.02", per_1k_requests="0.5")
    e = prices.estimate(p, 3600, 2500)  # 60 min * 0.02 + 2.5 * 0.5
    assert e is not None
    assert (e.currency, e.scan_time, e.requests, e.total) == ("EUR", "1.20", "1.25", "2.45")
    # requests not recorded: that part is absent, not zero
    e = prices.estimate(p, 90, None)
    assert e is not None and e.requests is None and e.scan_time == "0.03" and e.total == "0.03"
    # only a request price set
    e = prices.estimate(prices.UnitPrices(per_1k_requests="1"), 600, None)
    assert e is not None and e.scan_time is None and e.requests is None and e.total == "0.00"


@pytest.mark.parametrize("bad", ["-1", "abc", "1e9", "0.0000001", "NaN", "Infinity", True])
def test_prices_are_validated(bad: object) -> None:
    with pytest.raises(ValidationError):
        prices.UnitPrices(per_scan_minute=bad)  # type: ignore[arg-type]


def test_prices_normalised() -> None:
    p = prices.UnitPrices(per_scan_minute="0.050", per_1k_requests=" 10 ")
    assert p.per_scan_minute == "0.05" and p.per_1k_requests == "10"
    assert prices.UnitPrices(per_scan_minute="").per_scan_minute is None
    with pytest.raises(ValidationError):
        prices.UnitPrices(currency="euro")
