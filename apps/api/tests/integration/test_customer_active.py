"""Active tests on a customer's own site (Phase 5B) against real PostgreSQL + Redis.

By default nothing can start: the founder's go and the final terms are missing. A live OOB
collaborator AND its own go (CUSTOMER_ACTIVE_SSRF_GO) gate SSRF only: without them the other
modules still run and SSRF is refused.
With every lock opened in the test (never in production config), the scan is queued once per
site, with the customer's consent to exactly the current terms, and the customer can stop it.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import select, update

from guardhub_api.active import kill, owner_scan
from guardhub_api.billing import entitlements
from guardhub_api.config import get_settings
from guardhub_api.db.models import ActiveConsent, Module, Project
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.scans.queue import JOBS_STREAM

from .conftest import new_client, signed_in

TERMS_TEXT = b"GuardHub active-testing terms (test only)\n"
TERMS = ("2026-12-01", hashlib.sha256(TERMS_TEXT).hexdigest())
CHECKS = ["active_cors", "active_xss"]


async def _site(client: httpx.AsyncClient, *, verified: bool = True, plan: str = "pro") -> str:
    """A site of the signed-in customer, whose plan (default pro) covers active testing."""
    r = await client.post(
        "/api/v1/projects", json={"name": "Mine", "target_url": f"mine-{uuid.uuid4().hex[:6]}.example"}
    )
    project_id = r.json()["id"]
    async with db_session(DbContext.system()) as session:
        owner = (
            await session.execute(select(Project.user_id).where(Project.id == uuid.UUID(project_id)))
        ).scalar_one()
        await entitlements.set_plan(
            session, user_id=owner, plan=plan, actor="system:test", source="manual", reason="test"
        )
    if verified:
        async with db_session(DbContext.system()) as session:
            await session.execute(
                update(Project).where(Project.id == uuid.UUID(project_id))
                .values(ownership_verified_at=datetime.now(UTC), ownership_method="well_known")
            )  # fmt: skip
    return project_id


async def _open_every_lock(redis: Redis, monkeypatch: pytest.MonkeyPatch, *, oob: bool = True) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "customer_active_testing_go", True)
    monkeypatch.setattr(s, "active_tos_version", TERMS[0])
    monkeypatch.setattr(s, "active_tos_sha256", TERMS[1])
    legal = tempfile.mkdtemp()  # the published text, exactly as hashed (legal.py)
    (Path(legal) / f"active-testing-{TERMS[0]}.txt").write_bytes(TERMS_TEXT)
    monkeypatch.setattr(s, "legal_dir", legal)
    monkeypatch.setattr(s, "active_testing_approved", True)
    info = {"consumer": "test", "active_enabled": True, "active_oob": oob}
    await redis.set(owner_scan.SCANNER_INFO_PREFIX + "test", json.dumps(info))
    async with db_session(DbContext.system()) as session:
        await session.execute(
            update(Module).where(Module.key.in_([*CHECKS, "active_ssrf"])).values(enabled_global=True)
        )


@pytest.fixture
async def modules_restored() -> object:
    yield
    async with db_session(DbContext.system()) as session:
        await session.execute(update(Module).where(Module.key.like("active_%")).values(enabled_global=False))


async def _active_jobs(redis: Redis) -> list[dict[str, object]]:
    return [
        j
        for j in (json.loads(f["payload"]) for _, f in await redis.xrange(JOBS_STREAM))
        if j.get("kind") == "active_scan"
    ]


def _body(**kw: object) -> dict[str, object]:
    return {"checks": CHECKS, "exclude": ["/admin"], "terms_version": TERMS[0], "accept_terms": True, **kw}


async def test_off_by_default_nothing_is_queued(client: httpx.AsyncClient, redis: Redis) -> None:
    await signed_in(client)
    project_id = await _site(client)
    r = await client.get(f"/api/v1/projects/{project_id}/active")
    assert r.status_code == 200
    body = r.json()
    assert body["available"] is False
    assert {"customer_go", "terms_final", "approval"} <= set(body["blocked_by"])
    assert "oob_live" not in body["blocked_by"]  # OOB gates SSRF only, never the whole plan
    assert "active_idor" not in body["checks"]
    r = await client.post(f"/api/v1/projects/{project_id}/active/scans", json=_body())
    assert r.status_code == 422 and r.json()["error"]["code"] == "customer_active_not_live"
    assert await _active_jobs(redis) == []


async def test_with_every_lock_open_one_scan_per_site_with_consent_and_a_stop(
    client: httpx.AsyncClient, redis: Redis, monkeypatch: pytest.MonkeyPatch, modules_restored: object
) -> None:
    await signed_in(client)
    project_id = await _site(client)
    unverified = await _site(client, verified=False)
    await _open_every_lock(redis, monkeypatch)

    r = await client.get(f"/api/v1/projects/{unverified}/active")
    assert r.json()["blocked_by"] == ["site_verified"]
    assert (await client.post(f"/api/v1/projects/{unverified}/active/scans", json=_body())).status_code == 422

    r = await client.post(f"/api/v1/projects/{project_id}/active/scans", json=_body(accept_terms=False))
    assert r.status_code == 422 and r.json()["error"]["code"] == "terms_not_accepted"
    r = await client.post(f"/api/v1/projects/{project_id}/active/scans", json=_body(terms_version="old"))
    assert r.json()["error"]["code"] == "terms_not_accepted"
    r = await client.post(f"/api/v1/projects/{project_id}/active/scans", json=_body(checks=["active_idor"]))
    assert r.json()["error"]["code"] == "not_a_customer_active_check"

    r = await client.post(f"/api/v1/projects/{project_id}/active/scans", json=_body())
    assert r.status_code == 202, r.text
    scan_id = r.json()["scan_id"]
    [job] = await _active_jobs(redis)
    assert job["scan_id"] == scan_id and job["checks"] == CHECKS and job["exclude"] == ["/admin"]
    assert job["token"]  # the scanner proves ownership again before the first request
    # The invariant: a customer's active scan is proven with the customer's OWN project token
    # (§9.2), never an admin trusted-domain token; the customer has none (none exists here).
    async with db_session(DbContext.system()) as session:
        project = await session.get(Project, uuid.UUID(project_id))
    assert project is not None and project.ownership_method == "well_known"
    assert job["token"] == project.verification_token
    assert job["target"] == project.target_url
    async with db_session(DbContext.system()) as session:
        consent = (await session.execute(select(ActiveConsent).where(ActiveConsent.id == uuid.UUID(str(job["consent_id"]))))).scalar_one()  # fmt: skip
    assert consent.consent_version == f"customer-{TERMS[0]}" and consent.consent_sha256 == TERMS[1]

    r = await client.post(f"/api/v1/projects/{project_id}/active/scans", json=_body())
    assert r.status_code == 409  # one active scan per site
    assert (await client.get(f"/api/v1/projects/{project_id}/active")).json()["running_scan_id"] == scan_id

    async with new_client("198.51.100.91") as stranger:
        await signed_in(stranger)
        r = await stranger.post(f"/api/v1/projects/{project_id}/active/scans/{scan_id}/stop")
        assert r.status_code == 404  # never someone else's site
    assert not (await kill.state(redis, uuid.UUID(scan_id))).engaged
    r = await client.post(f"/api/v1/projects/{project_id}/active/scans/{scan_id}/stop")
    assert r.status_code == 204
    assert (await kill.state(redis, uuid.UUID(scan_id))).engaged


async def test_the_global_kill_switch_still_wins(
    client: httpx.AsyncClient, redis: Redis, monkeypatch: pytest.MonkeyPatch, modules_restored: object
) -> None:
    await signed_in(client)
    project_id = await _site(client)
    await _open_every_lock(redis, monkeypatch)
    await kill.engage(redis, None)
    try:
        r = await client.post(f"/api/v1/projects/{project_id}/active/scans", json=_body())
        assert r.status_code == 422 and "kill" in r.json()["error"]["details"]["blocked_by"]
    finally:
        await kill.release(redis, None)
    assert await _active_jobs(redis) == []


async def test_without_oob_the_other_modules_run_and_ssrf_is_not_covered(
    client: httpx.AsyncClient, redis: Redis, monkeypatch: pytest.MonkeyPatch, modules_restored: object
) -> None:
    await signed_in(client)
    project_id = await _site(client)
    await _open_every_lock(redis, monkeypatch, oob=False)
    body = (await client.get(f"/api/v1/projects/{project_id}/active")).json()
    assert body["available"] is True and body["blocked_by"] == []
    assert body["ssrf_covered"] is False
    assert "active_ssrf" not in body["checks"] and set(CHECKS) <= set(body["checks"])

    r = await client.post(f"/api/v1/projects/{project_id}/active/scans", json=_body(checks=["active_ssrf"]))
    assert r.status_code == 422 and r.json()["error"]["code"] == "oob_not_configured"
    assert await _active_jobs(redis) == []

    r = await client.post(f"/api/v1/projects/{project_id}/active/scans", json=_body())
    assert r.status_code == 202, r.text
    [job] = await _active_jobs(redis)
    assert job["checks"] == CHECKS and "active_ssrf" not in job["checks"]


async def test_with_oob_ssrf_still_needs_its_own_go(
    client: httpx.AsyncClient, redis: Redis, monkeypatch: pytest.MonkeyPatch, modules_restored: object
) -> None:
    await signed_in(client)
    project_id = await _site(client)
    await _open_every_lock(redis, monkeypatch, oob=True)  # live OOB, CUSTOMER_ACTIVE_SSRF_GO off
    body = (await client.get(f"/api/v1/projects/{project_id}/active")).json()
    assert body["available"] is True and body["ssrf_covered"] is False
    assert "active_ssrf" not in body["checks"]
    r = await client.post(f"/api/v1/projects/{project_id}/active/scans", json=_body(checks=["active_ssrf"]))
    assert r.status_code == 422 and r.json()["error"]["code"] == "ssrf_not_live"
    assert await _active_jobs(redis) == []


async def test_with_oob_and_the_ssrf_go_ssrf_is_offered(
    client: httpx.AsyncClient, redis: Redis, monkeypatch: pytest.MonkeyPatch, modules_restored: object
) -> None:
    await signed_in(client)
    project_id = await _site(client)
    await _open_every_lock(redis, monkeypatch, oob=True)
    monkeypatch.setattr(get_settings(), "customer_active_ssrf_go", True)
    body = (await client.get(f"/api/v1/projects/{project_id}/active")).json()
    assert body["ssrf_covered"] is True and "active_ssrf" in body["checks"]


async def test_terms_must_be_the_published_file(
    client: httpx.AsyncClient, redis: Redis, monkeypatch: pytest.MonkeyPatch, modules_restored: object
) -> None:
    await signed_in(client)
    project_id = await _site(client)
    await _open_every_lock(redis, monkeypatch)
    r = await client.get("/api/v1/legal/active-testing")
    assert r.status_code == 200 and r.json()["text"] == TERMS_TEXT.decode() and r.json()["sha256"] == TERMS[1]
    monkeypatch.setattr(get_settings(), "active_tos_sha256", "b" * 64)  # hash set, file differs
    assert (await client.get("/api/v1/legal/active-testing")).status_code == 404
    body = (await client.get(f"/api/v1/projects/{project_id}/active")).json()
    assert "terms_final" in body["blocked_by"] and body["terms_version"] is None


def _publish_terms(monkeypatch: pytest.MonkeyPatch, version: str) -> str:
    """Publish a terms file of this version (legal.py: exactly the hashed text in LEGAL_DIR)."""
    text = f"GuardHub active-testing terms {version} (test only)\n".encode()
    digest = hashlib.sha256(text).hexdigest()
    legal = tempfile.mkdtemp()
    (Path(legal) / f"active-testing-{version}.txt").write_bytes(text)
    s = get_settings()
    monkeypatch.setattr(s, "active_tos_version", version)
    monkeypatch.setattr(s, "active_tos_sha256", digest)
    monkeypatch.setattr(s, "legal_dir", legal)
    return digest


async def test_form_tests_need_terms_that_cover_post(
    client: httpx.AsyncClient, redis: Redis, monkeypatch: pytest.MonkeyPatch, modules_restored: object
) -> None:
    await signed_in(client)
    project_id = await _site(client)
    await _open_every_lock(redis, monkeypatch)  # terms 2026-12-01: published, but not covering POST
    async with db_session(DbContext.system()) as session:
        await session.execute(
            update(Module).where(Module.key.in_(["active_forms", "active_auth"])).values(enabled_global=True)
        )
    body = (await client.get(f"/api/v1/projects/{project_id}/active")).json()
    assert "active_forms" not in body["checks"] and "active_auth" not in body["checks"]
    assert body["available"] is True  # the other active checks are unaffected
    r = await client.post(f"/api/v1/projects/{project_id}/active/scans", json=_body(checks=["active_forms"]))
    assert r.status_code == 422 and r.json()["error"]["code"] == "terms_not_covering_forms"
    assert await _active_jobs(redis) == []

    digest = _publish_terms(monkeypatch, "2026-12-06")  # the signed text that covers the POST lane
    body = (await client.get(f"/api/v1/projects/{project_id}/active")).json()
    assert "active_forms" in body["checks"] and "active_auth" not in body["checks"]
    assert body["terms_version"] == "2026-12-06"
    r = await client.post(
        f"/api/v1/projects/{project_id}/active/scans",
        json=_body(checks=["active_auth"], terms_version="2026-12-06"),
    )
    assert r.json()["error"]["code"] == "not_a_customer_active_check"  # needs test accounts: not offered
    r = await client.post(
        f"/api/v1/projects/{project_id}/active/scans",
        json=_body(checks=["active_forms"], terms_version="2026-12-06"),
    )
    assert r.status_code == 202, r.text
    [job] = await _active_jobs(redis)
    assert job["checks"] == ["active_forms"]
    async with db_session(DbContext.system()) as session:
        consent = (await session.execute(select(ActiveConsent).where(ActiveConsent.id == uuid.UUID(str(job["consent_id"]))))).scalar_one()  # fmt: skip
    assert consent.consent_version == "customer-2026-12-06" and consent.consent_sha256 == digest


@pytest.mark.parametrize(
    "check", ["active_graphql", "active_crlf", "active_cmdi", "active_path_traversal", "active_ssti"]
)
async def test_consolidated_terms_classes_are_not_offered_to_customers(
    client: httpx.AsyncClient,
    redis: Redis,
    monkeypatch: pytest.MonkeyPatch,
    modules_restored: object,
    check: str,
) -> None:
    # live-but-closed until one consolidated terms update names the class (founder policy 2026-12-18):
    # fail-closed, even switched on and under the signed form-POST terms
    await signed_in(client)
    project_id = await _site(client)
    await _open_every_lock(redis, monkeypatch)
    _publish_terms(monkeypatch, "2026-12-06")
    async with db_session(DbContext.system()) as session:
        await session.execute(update(Module).where(Module.key == check).values(enabled_global=True))
    body = (await client.get(f"/api/v1/projects/{project_id}/active")).json()
    assert check not in body["checks"] and body["available"] is True
    r = await client.post(
        f"/api/v1/projects/{project_id}/active/scans",
        json=_body(checks=[check], terms_version="2026-12-06"),
    )
    assert r.json()["error"]["code"] == "not_a_customer_active_check"
    assert await _active_jobs(redis) == []


async def test_the_plan_is_one_more_lock_and_opens_nothing(
    client: httpx.AsyncClient, redis: Redis, monkeypatch: pytest.MonkeyPatch, modules_restored: object
) -> None:
    await signed_in(client)
    project_id = await _site(client, plan="starter")  # passive checks only
    await _open_every_lock(redis, monkeypatch)
    body = (await client.get(f"/api/v1/projects/{project_id}/active")).json()
    assert body["available"] is False and body["blocked_by"] == ["plan"]
    r = await client.post(f"/api/v1/projects/{project_id}/active/scans", json=_body())
    assert r.status_code == 422 and r.json()["error"]["details"]["blocked_by"] == "plan"
    assert await _active_jobs(redis) == []

    # the top plan with every other lock closed: still nothing runs
    monkeypatch.setattr(get_settings(), "customer_active_testing_go", False)
    project_id = await _site(client, plan="internal_full")
    body = (await client.get(f"/api/v1/projects/{project_id}/active")).json()
    assert body["available"] is False and "customer_go" in body["blocked_by"]
    assert "plan" not in body["blocked_by"]
    assert await _active_jobs(redis) == []
