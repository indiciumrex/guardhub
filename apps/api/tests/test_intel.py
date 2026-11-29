"""Threat intel (§18): the API reads the scanner's KEV/EPSS keys; it never fetches anything."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import fakeredis
import pytest

from guardhub_api.intel import service as intel

NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)


@pytest.fixture
def redis() -> fakeredis.FakeAsyncRedis:
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture(autouse=True)
def _fresh_cache() -> Iterator[None]:
    intel.reset_cache()
    yield
    intel.reset_cache()


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


async def seed(redis: fakeredis.FakeAsyncRedis, fetched: datetime = NOW) -> None:
    kev = {
        "catalog_version": "2026.11.28",
        "date_released": "2026-11-28T15:00:00.000Z",
        "fetched_at": _iso(fetched),
        "count": 2,
        "vulns": {
            "CVE-2021-44228": {
                "date_added": "2021-12-10",
                "due_date": "2021-12-24",
                "ransomware": True,
                "vendor": "Apache",
                "product": "Log4j2",
                "name": "Apache Log4j2 Remote Code Execution Vulnerability",
            },
            "CVE-2020-11022": {"date_added": "2025-01-23", "due_date": "2025-02-13", "ransomware": False},
        },
    }
    epss = {
        "fetched_at": _iso(fetched - timedelta(hours=1)),
        "count": 2,
        "scores": {
            "CVE-2021-44228": {"epss": 0.97, "percentile": 0.999, "date": "2026-11-28"},
            "CVE-2020-11023": {"epss": 0.2, "percentile": 0.9, "date": "2026-11-28"},
        },
    }
    await redis.set(intel.KEY_KEV, json.dumps(kev))
    await redis.set(intel.KEY_EPSS, json.dumps(epss))


async def test_register_cves_keeps_only_valid_ids(redis: fakeredis.FakeAsyncRedis) -> None:
    await intel.register_cves(redis, ["CVE-2021-44228", "cve-2020-11022", "GHSA-xxxx", "CVE-21-1", ""])
    assert await redis.smembers(intel.KEY_CVES) == {"CVE-2021-44228", "CVE-2020-11022"}
    await intel.register_cves(redis, [])  # nothing to do, no error


async def test_register_cves_never_raises() -> None:
    class Broken:
        async def sadd(self, *_: object) -> int:
            raise ConnectionError("down")

    await intel.register_cves(Broken(), ["CVE-2021-44228"])  # type: ignore[arg-type]


async def test_lookup(redis: fakeredis.FakeAsyncRedis) -> None:
    await seed(redis)
    got = await intel.lookup(redis, ["CVE-2021-44228", "CVE-2020-11023", "CVE-1999-0001", "junk"])
    assert set(got) == {"CVE-2021-44228", "CVE-2020-11023", "CVE-1999-0001"}
    log4j = got["CVE-2021-44228"]
    assert log4j.kev is not None and log4j.kev.ransomware and log4j.kev.date_added == "2021-12-10"
    assert log4j.epss == 0.97 and log4j.percentile == 0.999
    assert got["CVE-2020-11023"].kev is None and got["CVE-2020-11023"].epss == 0.2
    assert got["CVE-1999-0001"].kev is None and got["CVE-1999-0001"].epss is None


async def test_lookup_is_cached(redis: fakeredis.FakeAsyncRedis) -> None:
    await seed(redis)
    assert (await intel.lookup(redis, ["CVE-2021-44228"]))["CVE-2021-44228"].kev is not None
    await redis.delete(intel.KEY_KEV, intel.KEY_EPSS)
    # served from the 5-minute in-process cache
    assert (await intel.lookup(redis, ["CVE-2021-44228"]))["CVE-2021-44228"].kev is not None
    intel.reset_cache()
    assert (await intel.lookup(redis, ["CVE-2021-44228"]))["CVE-2021-44228"].kev is None


async def test_lookup_without_data_or_redis() -> None:
    class Broken:
        async def mget(self, *_: object) -> list[str]:
            raise ConnectionError("down")

    got = await intel.lookup(Broken(), ["CVE-2021-44228"])  # type: ignore[arg-type]
    assert got["CVE-2021-44228"].kev is None and got["CVE-2021-44228"].epss is None


async def test_threats_take_the_worst_cve(redis: fakeredis.FakeAsyncRedis) -> None:
    await seed(redis)
    threats = await intel.threats_for(
        redis,
        {
            "a": ["CVE-2020-11022", "CVE-2020-11023", "CVE-2021-44228"],
            "b": ["CVE-2020-11023"],
            "none": [],
        },
    )
    assert set(threats) == {"a", "b"}
    a = threats["a"]
    assert a.kev and a.ransomware and a.kev_cves == ["CVE-2020-11022", "CVE-2021-44228"]
    assert a.kev_date_added == "2021-12-10"
    assert a.epss == 0.97 and a.epss_percentile == 0.999 and a.epss_cve == "CVE-2021-44228"
    # the older of the two feeds
    assert a.intel_fetched_at == NOW - timedelta(hours=1)
    b = threats["b"]
    assert not b.kev and not b.ransomware and b.kev_date_added is None and b.epss == 0.2


async def test_corrupt_keys_mean_no_data(redis: fakeredis.FakeAsyncRedis) -> None:
    await redis.set(intel.KEY_KEV, "not json")
    await redis.set(intel.KEY_EPSS, json.dumps({"scores": {"CVE-2021-44228": {"epss": "high"}}}))
    t = (await intel.threats_for(redis, {"x": ["CVE-2021-44228"]}))["x"]
    assert not t.kev and t.epss is None and t.intel_fetched_at is None


async def test_status_fresh_stale_never(redis: fakeredis.FakeAsyncRedis) -> None:
    never = await intel.status(redis, now=NOW)
    assert never.kev.state == "never" and never.epss.state == "never" and never.tracked_cves == 0
    assert never.stale_after_hours == 48

    await seed(redis)
    await intel.register_cves(redis, ["CVE-2021-44228", "CVE-2020-11023"])
    fresh = await intel.status(redis, now=NOW + timedelta(hours=12))
    assert fresh.kev.state == "fresh" and fresh.kev.count == 2 and fresh.kev.catalog_version == "2026.11.28"
    assert fresh.epss.state == "fresh" and fresh.epss.count == 2 and fresh.tracked_cves == 2

    stale = await intel.status(redis, now=NOW + timedelta(hours=49))
    assert stale.kev.state == "stale" and stale.epss.state == "stale"


async def test_status_without_redis() -> None:
    class Broken:
        async def mget(self, *_: object) -> list[str]:
            raise ConnectionError("down")

    s = await intel.status(Broken())  # type: ignore[arg-type]
    assert s.kev.state == "never" and s.tracked_cves is None
