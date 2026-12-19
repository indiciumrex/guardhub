"""exposed_services connects to ports other than the site's own, so it must never reach a host whose
ownership is not proven (§9.2; the founder's condition for non-HTTP ports).

With the module switched on, every way to start a site scan is tried without a proof: a saved
project, its schedule, the one-time public scan and the super-admin observe scan. Nothing may be
queued. The same project and public scan then run it once the proof is there, so the refusals are
not just a module that never runs.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import select, update

from guardhub_api.config import get_settings
from guardhub_api.db.models import Module, Project
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.findings.contract_gen import OBSERVE_CHECK_IDS, SITE_CHECK_IDS

from .conftest import FakeScanner, new_client, signed_in
from .test_observe import OBSERVE, _body, _me, _queued_kinds
from .test_trusted_domains import make_admin

CHECK = "exposed_services"


async def _switch(on: bool) -> None:
    async with db_session(DbContext.system()) as session:
        await session.execute(update(Module).where(Module.key == CHECK).values(enabled_global=on))


@pytest.fixture
async def module_on() -> AsyncIterator[None]:
    async with db_session(DbContext.system()) as session:
        shipped = (await session.execute(select(Module.enabled_global).where(Module.key == CHECK))).scalar()
    assert shipped is False  # migration 0057 ships it switched off
    await _switch(True)
    yield
    await _switch(False)


def _error(r: httpx.Response) -> tuple[int, str]:
    return r.status_code, r.json()["error"]["code"]


async def test_a_project_needs_the_proof(module_on: None, redis: Redis, scanner: FakeScanner) -> None:
    async with new_client("198.51.100.231") as client:
        await signed_in(client)
        r = await client.post("/api/v1/projects", json={"name": "S", "target_url": "services.example.com"})
        path = f"/api/v1/projects/{r.json()['id']}"

        # never verified: no manual scan, no schedule
        assert _error(await client.post(f"{path}/scans")) == (422, "ownership_not_verified")
        r = await client.patch(path, json={"scan_frequency": "weekly"})
        assert _error(r) == (422, "ownership_not_verified")

        # the token is not on the site: verification fails and the project stays locked
        scanner.verify_ok = False
        assert _error(await client.post(f"{path}/verify")) == (422, "ownership_not_verified")
        assert _error(await client.post(f"{path}/scans")) == (422, "ownership_not_verified")

        # proven once, but the proof is stale and no longer there
        scanner.verify_ok = True
        assert (await client.post(f"{path}/verify")).json()["verified"] is True
        async with db_session(DbContext.system()) as session:
            await session.execute(
                update(Project)
                .where(Project.id == uuid.UUID(path.rsplit("/", 1)[1]))
                .values(ownership_verified_at=datetime.now(UTC) - timedelta(days=31))
            )
        scanner.verify_ok = False
        assert _error(await client.post(f"{path}/scans")) == (422, "ownership_not_verified")
        assert await _queued_kinds(redis) == []

        # with the proof, and only then, the scan runs it
        scanner.verify_ok = True
        assert (await client.post(f"{path}/scans")).status_code == 202
        (job,) = await _queued_kinds(redis)
        assert job[0] == "scan" and CHECK in job[1]


async def test_a_public_scan_needs_the_proof(module_on: None, redis: Redis, scanner: FakeScanner) -> None:
    async with new_client("198.51.100.232") as anon:
        r = await anon.post("/api/v1/public/challenges", json={"target_url": "services-once.example.com"})
        assert r.status_code == 201, r.text
        path = f"/api/v1/public/challenges/{r.json()['challenge_id']}/scan"
        scanner.verify_ok = False
        assert _error(await anon.post(path)) == (422, "ownership_not_verified")
        assert await _queued_kinds(redis) == []
        scanner.verify_ok = True
        r = await anon.post(path)
        assert r.status_code == 202, r.text
        (job,) = await _queued_kinds(redis)
        assert job[0] == "scan" and CHECK in job[1]


async def test_an_observe_scan_never_runs_it(
    module_on: None, client: httpx.AsyncClient, redis: Redis, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert CHECK in SITE_CHECK_IDS and CHECK not in OBSERVE_CHECK_IDS
    await make_admin(client)
    monkeypatch.setattr(get_settings(), "super_admin_ids", str(await _me(client)))
    monkeypatch.setattr(get_settings(), "observe_scan_enabled", True)
    ready = (await client.get(OBSERVE)).json()
    assert CHECK in ready["needs_verified_site"] and CHECK not in ready["checks"]
    for checks in ([CHECK], ["tls_cert", CHECK]):
        r = await client.post(OBSERVE, json=_body(checks=checks))
        assert _error(r) == (422, "ownership_required")
    assert await _queued_kinds(redis) == []
    assert (await client.post(OBSERVE, json=_body())).status_code == 202  # every observe-only check
    (job,) = await _queued_kinds(redis)
    assert job[0] == "observe_scan" and CHECK not in job[1]
