"""The aggregation math (pure, no I/O): scan rows in, usage per customer, per module and in total.

Definitions (docs/admin/cost.md):
- duration = finished_at - started_at (wall-clock), only for scans that have both timestamps;
  queue wait = started_at - created_at. Percentiles use the nearest-rank method.
- requests sent = active request log entries with outcome `sent` or `error` (an `error` request
  went out but got no answer). Refused ones (scope, budget, breaker, kill switch) were never sent
  and are counted apart. Only active tests keep a request log, and only for 30 days, so `None`
  means "not recorded", never zero.
- per-check timing is not recorded: a check's figures are counts only.
"""

from __future__ import annotations

import math
import uuid
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime

SENT_OUTCOMES = frozenset({"sent", "error"})


@dataclass(frozen=True, slots=True)
class ScanRow:
    id: uuid.UUID
    user_id: uuid.UUID | None
    status: str
    error: str | None
    trigger: str
    target_url: str
    checks: tuple[str, ...]
    failed_checks: tuple[str, ...]
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


@dataclass(slots=True)
class RequestTally:
    """One scan's active request log, per module."""

    sent: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    not_sent: dict[str, int] = field(default_factory=lambda: defaultdict(int))

    def add(self, module: str, outcome: str, n: int) -> None:
        (self.sent if outcome in SENT_OUTCOMES else self.not_sent)[module] += n

    @property
    def total_sent(self) -> int:
        return sum(self.sent.values())

    @property
    def total_not_sent(self) -> int:
        return sum(self.not_sent.values())


def percentile(values: Sequence[float], p: float) -> float | None:
    """Nearest-rank percentile (p in 0..100) of `values`; None for no values."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(p / 100 * len(ordered)))
    return float(ordered[min(rank, len(ordered)) - 1])


def duration_seconds(row: ScanRow) -> float | None:
    if row.started_at is None or row.finished_at is None or row.finished_at < row.started_at:
        return None
    return (row.finished_at - row.started_at).total_seconds()


def queue_wait_seconds(row: ScanRow) -> float | None:
    if row.started_at is None or row.started_at < row.created_at:
        return None
    return (row.started_at - row.created_at).total_seconds()


def outcome(row: ScanRow) -> str:
    """completed | failed | timed_out | cancelled | unfinished (queued or running)."""
    if row.status == "done":
        return "completed"
    if row.status == "failed":
        return "timed_out" if row.error == "timeout" else "failed"
    if row.status == "cancelled":
        return "cancelled"
    return "unfinished"


@dataclass(slots=True)
class Usage:
    scans: int = 0
    completed: int = 0
    failed: int = 0
    timed_out: int = 0
    cancelled: int = 0
    unfinished: int = 0
    timed_scans: int = 0  # scans with both timestamps (the duration figures cover these)
    duration_total_seconds: float = 0.0
    duration_p50_seconds: float | None = None
    duration_p95_seconds: float | None = None
    queue_wait_p50_seconds: float | None = None
    queue_wait_p95_seconds: float | None = None
    active_scans: int = 0  # scans that included an active check (the only ones with a request log)
    request_logged_scans: int = 0  # scans whose request log is still kept
    requests_sent: int | None = None  # None: not recorded for any scan here
    requests_not_sent: int | None = None
    findings: int = 0


def summarise(
    rows: Iterable[ScanRow],
    findings_by_scan: Mapping[uuid.UUID, int],
    requests_by_scan: Mapping[uuid.UUID, RequestTally],
    active_checks: frozenset[str],
) -> Usage:
    u = Usage()
    durations: list[float] = []
    waits: list[float] = []
    for r in rows:
        u.scans += 1
        setattr(u, outcome(r), getattr(u, outcome(r)) + 1)
        d = duration_seconds(r)
        if d is not None:
            durations.append(d)
        w = queue_wait_seconds(r)
        if w is not None:
            waits.append(w)
        if active_checks.intersection(r.checks):
            u.active_scans += 1
        tally = requests_by_scan.get(r.id)
        if tally is not None:
            u.request_logged_scans += 1
            u.requests_sent = (u.requests_sent or 0) + tally.total_sent
            u.requests_not_sent = (u.requests_not_sent or 0) + tally.total_not_sent
        u.findings += findings_by_scan.get(r.id, 0)
    u.timed_scans = len(durations)
    u.duration_total_seconds = float(sum(durations))
    u.duration_p50_seconds = percentile(durations, 50)
    u.duration_p95_seconds = percentile(durations, 95)
    u.queue_wait_p50_seconds = percentile(waits, 50)
    u.queue_wait_p95_seconds = percentile(waits, 95)
    return u


def by_tenant(rows: Iterable[ScanRow]) -> dict[uuid.UUID | None, list[ScanRow]]:
    """Scans grouped by the account that started them (None: scans without an account)."""
    out: dict[uuid.UUID | None, list[ScanRow]] = defaultdict(list)
    for r in rows:
        out[r.user_id].append(r)
    return dict(out)


@dataclass(slots=True)
class ModuleUsage:
    check_id: str
    runs: int = 0  # scans that included the check
    could_not_run: int = 0
    findings: int = 0
    requests_sent: int | None = None  # active checks only, while the request log is kept
    requests_not_sent: int | None = None
    request_logged_scans: int = 0


def per_module(
    rows: Iterable[ScanRow],
    findings_by_scan_check: Mapping[tuple[uuid.UUID, str], int],
    requests_by_scan: Mapping[uuid.UUID, RequestTally],
) -> list[ModuleUsage]:
    """One entry per check seen in the window, most runs first. Counts only: per-check timing is
    not recorded (a scan runs its checks in parallel; only the whole scan is timed)."""
    mods: dict[str, ModuleUsage] = {}

    def get(check: str) -> ModuleUsage:
        if check not in mods:
            mods[check] = ModuleUsage(check)
        return mods[check]

    for r in rows:
        for c in r.checks:
            get(c).runs += 1
        for c in r.failed_checks:
            get(c).could_not_run += 1
        tally = requests_by_scan.get(r.id)
        if tally is None:
            continue
        for module in set(tally.sent) | set(tally.not_sent):
            m = get(module)
            m.request_logged_scans += 1
            m.requests_sent = (m.requests_sent or 0) + tally.sent.get(module, 0)
            m.requests_not_sent = (m.requests_not_sent or 0) + tally.not_sent.get(module, 0)
    for (_scan_id, check), n in findings_by_scan_check.items():
        get(check).findings += n
    return sorted(mods.values(), key=lambda m: (-m.runs, m.check_id))
