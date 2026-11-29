"""Threat intel (§18) against real PostgreSQL + Redis: ingestion tracks a finding's CVE ids for the
scanner's EPSS refresh, the admin findings view carries the KEV/EPSS context read from the
scanner's keys, and the feed status is admin-only and reports never/fresh."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

import httpx
from redis.asyncio import Redis

from guardhub_api.admin.bootstrap import _set_role
from guardhub_api.db.models import Scan
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.intel import service as intel
from guardhub_api.scans.ingest import handle_event

from .conftest import raw_finding, signed_in

ADMIN = "/api/v1/admin"


async def test_intel_status_is_admin_only(client: httpx.AsyncClient) -> None:
    await signed_in(client)
    assert (await client.get(f"{ADMIN}/intel/status")).status_code == 404


async def test_cve_findings_are_tracked_and_enriched(client: httpx.AsyncClient, redis: Redis) -> None:
    intel.reset_cache()
    email, _ = await signed_in(client)
    assert await _set_role(email, "admin") == 0

    status = (await client.get(f"{ADMIN}/intel/status")).json()
    assert status["kev"]["state"] == "never" and status["epss"]["state"] == "never"

    host = f"intel-{uuid.uuid4().hex[:8]}.example"
    async with db_session(DbContext.system()) as session:
        scan = Scan(
            target_url=f"https://{host}",
            status="running",
            checks=["js_libraries"],
            public_token_hash=uuid.uuid4().hex,
        )
        session.add(scan)
        await session.flush()
        scan_id = scan.id
    finding = raw_finding(
        "js_libraries",
        "vulnerable_js_library",
        f"https://{host}/js/jquery.js",
        {
            "library": "jquery",
            "version": "1.12.4",
            "advisories": "CVE-2020-11022, CVE-2020-11023",
            "fixed_version": "3.5.0",
            "script": "/js/jquery.js",
        },
    )
    await handle_event(
        redis,
        {
            "v": 1,
            "type": "scan.completed",
            "scan_id": str(scan_id),
            "at": datetime.now(UTC).isoformat(),
            "findings": [finding],
            "check_results": [{"check_id": "js_libraries", "status": "done"}],
        },
    )
    # ingestion tracked the public CVE ids for the scanner's EPSS refresh
    assert {"CVE-2020-11022", "CVE-2020-11023"} <= await redis.smembers(intel.KEY_CVES)

    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    await redis.set(
        intel.KEY_KEV,
        json.dumps({
            "catalog_version": "test", "date_released": now, "fetched_at": now, "count": 1,
            "vulns": {"CVE-2020-11022": {"date_added": "2025-01-23", "due_date": "2025-02-13", "ransomware": False}},
        }),
    )  # fmt: skip
    await redis.set(
        intel.KEY_EPSS,
        json.dumps(
            {"fetched_at": now, "count": 1, "scores": {"CVE-2020-11023": {"epss": 0.25, "percentile": 0.95}}}
        ),
    )
    intel.reset_cache()

    groups = (await client.get(f"{ADMIN}/findings", params={"check_id": "js_libraries"})).json()
    group = next(g for g in groups if g["fingerprint"] == finding["fingerprint"])
    threat = group["threat"]
    assert threat["kev"] is True and threat["kev_cves"] == ["CVE-2020-11022"]
    assert threat["kev_date_added"] == "2025-01-23" and threat["ransomware"] is False
    assert threat["epss"] == 0.25 and threat["epss_percentile"] == 0.95
    assert threat["intel_fetched_at"]

    status = (await client.get(f"{ADMIN}/intel/status")).json()
    assert status["kev"]["state"] == "fresh" and status["kev"]["count"] == 1
    assert status["epss"]["state"] == "fresh" and status["tracked_cves"] >= 2

    # findings without CVE ids carry no threat context
    other = (await client.get(f"{ADMIN}/findings", params={"check_id": "security_headers"})).json()
    assert all(g["threat"] is None for g in other)
    intel.reset_cache()
