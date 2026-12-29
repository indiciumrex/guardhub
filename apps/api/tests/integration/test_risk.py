"""Risk engine, policy and SLA against real PostgreSQL (RLS, migration 0034) + Redis
(docs/admin/risk-policy-sla.md).

Rules under test: every route is admin-only (404) and checks its console permission (403);
findings carry a priority with factors, fired rules and an SLA; asset criticality changes the
score, is audited and can change only in an admin/system context (DB trigger); policy and SLA
edits need config.manage, are validated against the fixed vocabulary and audited; an accepted
risk needs a reason by default."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError

from guardhub_api.db.models import Project, User
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.risk.policy import DEFAULT_POLICY
from guardhub_api.risk.sla import DEFAULT_SLA

from .admin_helpers import admin_secret
from .conftest import FakeScanner, new_client, signed_in
from .test_admin_center import customer_scan, make_admin

ADMIN = "/api/v1/admin"


@pytest.fixture(autouse=True)
async def _defaults_after() -> AsyncIterator[None]:
    """risk_settings is global: every test leaves the defaults behind."""
    yield
    async with db_session(DbContext.system()) as session:
        await session.execute(text("DELETE FROM risk_settings"))


async def _set_admin_role(email: str, role: str | None) -> None:
    user_id, _ = await admin_secret(email)
    async with db_session(DbContext.system()) as session:
        await session.execute(update(User).where(User.id == user_id).values(admin_role=role))


async def _project_of(scan_id: str) -> uuid.UUID:
    async with db_session(DbContext.system()) as session:
        pid = (
            await session.execute(text("SELECT project_id FROM scans WHERE id = :id"), {"id": scan_id})
        ).scalar_one()
        return uuid.UUID(str(pid))


async def test_risk_routes_are_admin_only(client: httpx.AsyncClient) -> None:
    await signed_in(client)
    for method, path, body in (
        ("GET", "/risk/findings", None),
        ("GET", "/risk/summary", None),
        ("GET", "/risk/settings", None),
        ("GET", "/risk/assets", None),
        ("PUT", "/risk/policy", DEFAULT_POLICY.model_dump(mode="json")),
        ("PUT", "/risk/sla", DEFAULT_SLA.model_dump(mode="json")),
        ("PUT", f"/projects/{uuid.uuid4()}/criticality", {"criticality": "high"}),
    ):
        r = await client.request(method, ADMIN + path, json=body)
        assert r.status_code == 404, (method, path, r.status_code)


async def test_priority_factors_policy_sla_and_criticality(redis: Redis, scanner: FakeScanner) -> None:
    async with new_client("198.51.100.31") as owner, new_client("198.51.100.32") as client:
        scan_id = await customer_scan(owner, redis, scanner)
        project_id = await _project_of(scan_id)
        await make_admin(client)

        rows = (await client.get(f"{ADMIN}/risk/findings", params={"limit": 200})).json()
        env = next(r for r in rows if r["latest_scan_id"] == scan_id and r["check_id"] == "exposed_files")
        csp = next(r for r in rows if r["latest_scan_id"] == scan_id and r["check_id"] == "security_headers")
        # .env exposed: a secret -> the default secrets_p1 rule makes it P1, with a reason
        assert env["risk"]["band"] == "P1"
        assert "secrets_p1" in [p["id"] for p in env["risk"]["policies"]]
        assert {f["name"] for f in env["risk"]["factors"]} >= {"cvss", "asset_criticality", "verification",
                                                               "exposure", "threat", "triage"}  # fmt: skip
        assert env["risk"]["sla"]["days"] == 7 and env["risk"]["sla"]["status"] in ("on_track", "due_soon")
        assert env["asset_criticality"] == "medium" and env["risk"]["exposure"] == "internet"
        # most urgent first
        bands = [r["risk"]["band"] for r in rows]
        assert bands == sorted(bands)
        # the same assessment on /admin/findings rows
        groups = (await client.get(f"{ADMIN}/findings", params={"check_id": "security_headers"})).json()
        g = next(x for x in groups if x["fingerprint"] == csp["fingerprint"])
        assert g["risk"]["score"] == csp["risk"]["score"] and g["risk"]["band"] == csp["risk"]["band"]

        # asset criticality: critical raises the score by 15 and is audited
        r = await client.put(f"{ADMIN}/projects/{project_id}/criticality", json={"criticality": "critical"})
        assert r.status_code == 200, r.text
        assert r.json()["asset_criticality"] == "critical"
        assert (
            await client.put(f"{ADMIN}/projects/{project_id}/criticality", json={"criticality": "x"})
        ).status_code == 422
        assert (
            await client.put(f"{ADMIN}/projects/{uuid.uuid4()}/criticality", json={"criticality": "low"})
        ).status_code == 404
        rows2 = (await client.get(f"{ADMIN}/risk/findings", params={"limit": 200})).json()
        csp2 = next(r for r in rows2 if r["fingerprint"] == csp["fingerprint"])
        assert csp2["risk"]["score"] == min(100, csp["risk"]["score"] + 15)
        assert csp2["asset_criticality"] == "critical"
        trail = (
            await client.get(
                f"{ADMIN}/audit", params={"action": "project.criticality", "target": str(project_id)}
            )
        ).json()
        assert trail[0]["changes"]["from"] == "medium" and trail[0]["changes"]["to"] == "critical"
        assets = (
            await client.get(f"{ADMIN}/risk/assets", params={"criticality": "critical", "limit": 200})
        ).json()
        assert any(a["project_id"] == str(project_id) for a in assets)

        # policy: disable secrets_p1 -> the .env finding falls back to the engine's band
        policy = DEFAULT_POLICY.model_dump(mode="json")
        for rule in policy["rules"]:
            if rule["id"] == "secrets_p1":
                rule["enabled"] = False
        r = await client.put(f"{ADMIN}/risk/policy", json=policy)
        assert r.status_code == 200, r.text
        rows3 = (await client.get(f"{ADMIN}/risk/findings", params={"limit": 200})).json()
        env3 = next(x for x in rows3 if x["fingerprint"] == env["fingerprint"])
        assert "secrets_p1" not in [p["id"] for p in env3["risk"]["policies"]]
        assert env3["risk"]["band"] == env3["risk"]["engine_band"] or env3["risk"]["policies"]
        trail = (await client.get(f"{ADMIN}/audit", params={"action": "policy.updated"})).json()
        assert trail[0]["changes"]["changed"] == "secrets_p1"

        # only the fixed vocabulary is accepted
        bad = {"rules": [{"id": "evil", "conditions": [{"kind": "python", "value": "__import__('os')"}],
                          "effect": {"min_band": "P1"}}]}  # fmt: skip
        assert (await client.put(f"{ADMIN}/risk/policy", json=bad)).status_code == 422

        # SLA days
        r = await client.put(f"{ADMIN}/risk/sla", json={"P1": 3, "P2": 14, "P3": 60, "P4": 120})
        assert r.status_code == 200 and r.json()["sla"]["P1"] == 3
        assert (
            await client.put(f"{ADMIN}/risk/sla", json={"P1": 30, "P2": 14, "P3": 60, "P4": 120})
        ).status_code == 422
        trail = (await client.get(f"{ADMIN}/audit", params={"action": "sla.updated"})).json()
        assert trail[0]["changes"]["P1_from"] == "7" and trail[0]["changes"]["P1_to"] == "3"
        settings = (await client.get(f"{ADMIN}/risk/settings")).json()
        assert settings["sla"]["P1"] == 3 and settings["default_sla"]["P1"] == 7
        assert settings["weights"] and settings["vocabulary"] and settings["band_thresholds"]["P1"] == 70

        summary = (await client.get(f"{ADMIN}/risk/summary")).json()
        assert set(summary["counts"]) == {"on_track", "due_soon", "breached", "met", "not_applicable"}
        assert summary["assessed"] >= 2

        # an accepted risk needs a reason (default policy)
        await client.put(f"{ADMIN}/risk/policy", json=DEFAULT_POLICY.model_dump(mode="json"))
        r = await client.put(
            f"{ADMIN}/findings/{csp['fingerprint']}/triage", json={"status": "accepted", "note": ""}
        )
        assert r.status_code == 422 and r.json()["error"]["code"] == "accepted_risk_reason_required"
        r = await client.put(
            f"{ADMIN}/findings/{csp['fingerprint']}/triage",
            json={"status": "accepted", "note": "compensating WAF"},
        )
        assert r.status_code == 200
        rows4 = (await client.get(f"{ADMIN}/risk/findings", params={"limit": 200})).json()
        csp4 = next(x for x in rows4 if x["fingerprint"] == csp["fingerprint"])
        assert csp4["risk"]["sla"]["status"] == "not_applicable"
        assert any(f["value"] == "accepted" and f["points"] == -25 for f in csp4["risk"]["factors"])


async def test_permissions_per_console_role(client: httpx.AsyncClient) -> None:
    email = await make_admin(client)
    await _set_admin_role(email, "analyst")  # findings.view only
    assert (await client.get(f"{ADMIN}/risk/findings")).status_code == 200
    assert (await client.get(f"{ADMIN}/risk/settings")).status_code == 200
    r = await client.put(f"{ADMIN}/risk/policy", json=DEFAULT_POLICY.model_dump(mode="json"))
    assert r.status_code == 403 and r.json()["error"]["code"] == "permission_denied"
    assert (
        await client.put(f"{ADMIN}/risk/sla", json=DEFAULT_SLA.model_dump(mode="json"))
    ).status_code == 403
    r = await client.put(f"{ADMIN}/projects/{uuid.uuid4()}/criticality", json={"criticality": "high"})
    assert r.status_code == 403
    await _set_admin_role(email, "security_admin")  # findings.triage, no config.manage
    assert (
        await client.put(f"{ADMIN}/projects/{uuid.uuid4()}/criticality", json={"criticality": "high"})
    ).status_code == 404
    assert (
        await client.put(f"{ADMIN}/risk/sla", json=DEFAULT_SLA.model_dump(mode="json"))
    ).status_code == 403
    await _set_admin_role(email, "system_admin")  # config.manage
    assert (
        await client.put(f"{ADMIN}/risk/sla", json=DEFAULT_SLA.model_dump(mode="json"))
    ).status_code == 200


async def test_asset_criticality_changes_only_in_a_privileged_context(client: httpx.AsyncClient) -> None:
    email, _ = await signed_in(client)
    r = await client.post(
        "/api/v1/projects", json={"name": "Guard", "target_url": f"g-{uuid.uuid4().hex[:8]}.example"}
    )
    assert r.status_code == 201, r.text
    pid = uuid.UUID(r.json()["id"])
    async with db_session(DbContext.system()) as session:
        user_id = (await session.execute(select(User.id).where(User.email == email))).scalar_one()
    with pytest.raises(DBAPIError, match="admin or system context"):
        async with db_session(DbContext(role="user", user_id=user_id)) as session:
            await session.execute(
                text("UPDATE projects SET asset_criticality = 'low' WHERE id = :id"), {"id": pid}
            )
    # the customer still renames its own project
    async with db_session(DbContext(role="user", user_id=user_id)) as session:
        await session.execute(text("UPDATE projects SET name = 'Renamed' WHERE id = :id"), {"id": pid})
    with pytest.raises(DBAPIError, match="projects_asset_criticality_check"):
        async with db_session(DbContext.system()) as session:
            await session.execute(
                text("UPDATE projects SET asset_criticality = 'extreme' WHERE id = :id"), {"id": pid}
            )
    async with db_session(DbContext.system()) as session:
        await session.execute(
            text("UPDATE projects SET asset_criticality = 'high' WHERE id = :id"), {"id": pid}
        )
        assert (await session.get(Project, pid)) is not None
