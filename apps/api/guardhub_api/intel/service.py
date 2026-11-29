"""Threat intelligence on CVE findings (GUARDHUB_STANDARDS §18): CISA KEV + FIRST EPSS.

The API is air-gapped: it never fetches the feeds. The scanner (apps/scanner/internal/intel)
downloads them into Redis and the API only reads these keys (keep the names in sync):

- ``gh:intel:kev``  JSON ``{catalog_version, date_released, fetched_at, count,
  vulns: {CVE: {date_added, due_date, ransomware, vendor, product, name}}}``
- ``gh:intel:epss`` JSON ``{fetched_at, count, scores: {CVE: {epss, percentile, date}}}``
- ``gh:intel:cves`` SET of the CVE ids GuardHub has seen in findings (the API adds them here; the
  scanner asks FIRST for exactly these public ids, nothing else).

Both feed keys expire after 7 days on the scanner side, so a broken refresher shows "never"
instead of old data. Every read here is best effort: no Redis, no intel, never an error.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel
from redis.asyncio import Redis
from redis.exceptions import RedisError

log = logging.getLogger("guardhub.intel")

KEY_KEV = "gh:intel:kev"
KEY_EPSS = "gh:intel:epss"
KEY_CVES = "gh:intel:cves"
STALE_AFTER = timedelta(hours=48)
CACHE_SECONDS = 300.0
MAX_REGISTER = 500  # one scan reports at most 500 findings

_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


class KevEntry(BaseModel):
    date_added: str = ""
    due_date: str = ""
    ransomware: bool = False
    vendor: str = ""
    product: str = ""
    name: str = ""


class CveIntel(BaseModel):
    kev: KevEntry | None = None
    epss: float | None = None
    percentile: float | None = None


class ThreatView(BaseModel):
    """Threat context of one finding: the worst over its CVEs (additive, optional field)."""

    kev: bool  # at least one CVE is in CISA's Known Exploited Vulnerabilities catalogue
    kev_cves: list[str]
    kev_date_added: str | None  # earliest date_added among those
    ransomware: bool  # CISA: known use in ransomware campaigns
    epss: float | None  # highest EPSS probability (0-1) among the CVEs
    epss_percentile: float | None  # its percentile (0-1)
    epss_cve: str | None
    intel_fetched_at: datetime | None  # the older of the two feeds' fetch times (None = no data)


@dataclass(slots=True)
class _Snapshot:
    kev: dict[str, KevEntry] = field(default_factory=dict)
    kev_meta: dict[str, Any] = field(default_factory=dict)
    epss: dict[str, tuple[float, float]] = field(default_factory=dict)
    epss_meta: dict[str, Any] = field(default_factory=dict)


_cache: tuple[float, _Snapshot] | None = None


def reset_cache() -> None:
    """Drop the in-process cache (tests, or after a feed refresh you want to see at once)."""
    global _cache  # noqa: PLW0603 — process-wide cache
    _cache = None


def valid_cves(cves: Iterable[str]) -> list[str]:
    return sorted({c for c in (str(x).strip().upper() for x in cves) if _CVE.match(c)})


async def register_cves(redis: Redis, cves: Iterable[str]) -> None:
    """Track these CVE ids so the scanner scores them (EPSS). Best effort: never raises."""
    ids = valid_cves(cves)[:MAX_REGISTER]
    if not ids:
        return
    try:
        await redis.sadd(KEY_CVES, *ids)
    except (RedisError, OSError):  # intel must never break ingestion
        log.warning("intel_register_failed", extra={"cves": str(len(ids))})


def _loads(raw: object) -> dict[str, Any]:
    if not isinstance(raw, str | bytes):
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _parse(kev_raw: object, epss_raw: object) -> _Snapshot:
    snap = _Snapshot()
    kev = _loads(kev_raw)
    vulns = kev.pop("vulns", None)
    if isinstance(vulns, dict):
        for cve, entry in vulns.items():
            if isinstance(cve, str) and isinstance(entry, dict):
                try:
                    snap.kev[cve] = KevEntry.model_validate(entry)
                except ValueError:
                    continue
        snap.kev_meta = kev
    epss = _loads(epss_raw)
    scores = epss.pop("scores", None)
    if isinstance(scores, dict):
        for cve, s in scores.items():
            if isinstance(cve, str) and isinstance(s, dict):
                e, p = s.get("epss"), s.get("percentile")
                if isinstance(e, int | float) and isinstance(p, int | float):
                    snap.epss[cve] = (float(e), float(p))
        snap.epss_meta = epss
    return snap


async def _read(redis: Redis) -> _Snapshot:
    kev_raw, epss_raw = await redis.mget(KEY_KEV, KEY_EPSS)
    return _parse(kev_raw, epss_raw)


async def _snapshot(redis: Redis) -> _Snapshot:
    global _cache  # noqa: PLW0603 — process-wide cache
    now = time.monotonic()
    if _cache is not None and now - _cache[0] < CACHE_SECONDS:
        return _cache[1]
    try:
        snap = await _read(redis)
    except (RedisError, OSError):  # no Redis = no intel; not cached, retried next call
        log.warning("intel_read_failed")
        return _Snapshot()
    _cache = (now, snap)
    return snap


def _lookup(snap: _Snapshot, cves: Iterable[str]) -> dict[str, CveIntel]:
    out: dict[str, CveIntel] = {}
    for cve in valid_cves(cves):
        score = snap.epss.get(cve)
        out[cve] = CveIntel(
            kev=snap.kev.get(cve),
            epss=score[0] if score else None,
            percentile=score[1] if score else None,
        )
    return out


async def lookup(redis: Redis, cves: Iterable[str]) -> dict[str, CveIntel]:
    """KEV entry and EPSS score of each valid CVE id (None where a feed has no data)."""
    return _lookup(await _snapshot(redis), cves)


def _when(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _fetched_at(snap: _Snapshot) -> datetime | None:
    times = [
        t for t in (_when(snap.kev_meta.get("fetched_at")), _when(snap.epss_meta.get("fetched_at"))) if t
    ]
    return min(times) if times else None


def summarize(found: dict[str, CveIntel], fetched_at: datetime | None) -> ThreatView:
    """The worst over one finding's CVEs: any KEV entry, the highest EPSS score."""
    kev = {c: i.kev for c, i in found.items() if i.kev is not None}
    scored = [(i.epss, i.percentile or 0.0, c) for c, i in found.items() if i.epss is not None]
    best = max(scored) if scored else None
    added = sorted(e.date_added for e in kev.values() if e.date_added)
    return ThreatView(
        kev=bool(kev),
        kev_cves=sorted(kev),
        kev_date_added=added[0] if added else None,
        ransomware=any(e.ransomware for e in kev.values()),
        epss=best[0] if best else None,
        epss_percentile=best[1] if best else None,
        epss_cve=best[2] if best else None,
        intel_fetched_at=fetched_at,
    )


async def threats_for(redis: Redis, by_key: dict[str, list[str]]) -> dict[str, ThreatView]:
    """Threat context per finding (key -> its CVE ids) from one snapshot; keys without CVEs are
    left out, so callers send `threat: null` for them."""
    wanted = {k: ids for k, v in by_key.items() if (ids := valid_cves(v))}
    if not wanted:
        return {}
    snap = await _snapshot(redis)
    fetched = _fetched_at(snap)
    return {k: summarize(_lookup(snap, v), fetched) for k, v in wanted.items()}


# --------------------------------------------------------------------------------------------
# admin status
# --------------------------------------------------------------------------------------------

FeedState = Literal["fresh", "stale", "never"]


class FeedStatus(BaseModel):
    state: FeedState
    fetched_at: datetime | None
    count: int | None
    catalog_version: str | None = None  # KEV only
    date_released: str | None = None  # KEV only


class IntelStatus(BaseModel):
    kev: FeedStatus
    epss: FeedStatus
    tracked_cves: int | None  # None = Redis unavailable
    stale_after_hours: int


def _feed(meta: dict[str, Any], present: bool, now: datetime) -> FeedStatus:
    fetched = _when(meta.get("fetched_at")) if present else None
    if fetched is None:
        return FeedStatus(state="never", fetched_at=None, count=None)
    count = meta.get("count")
    state: FeedState = "stale" if now - fetched > STALE_AFTER else "fresh"
    version, released = meta.get("catalog_version"), meta.get("date_released")
    return FeedStatus(
        state=state,
        fetched_at=fetched,
        count=count if isinstance(count, int) else None,
        catalog_version=version if isinstance(version, str) else None,
        date_released=released if isinstance(released, str) else None,
    )


async def status(redis: Redis, now: datetime | None = None) -> IntelStatus:
    """Feed freshness for the admin (read straight from Redis, not from the cache)."""
    now = now or datetime.now(UTC)
    try:
        snap = await _read(redis)
        tracked: int | None = int(await redis.scard(KEY_CVES))
    except (RedisError, OSError):  # shown as "never", not as a 500
        log.warning("intel_status_read_failed")
        snap, tracked = _Snapshot(), None
    return IntelStatus(
        kev=_feed(snap.kev_meta, bool(snap.kev_meta), now),
        epss=_feed(snap.epss_meta, bool(snap.epss_meta), now),
        tracked_cves=tracked,
        stale_after_hours=int(STALE_AFTER.total_seconds() // 3600),
    )
