"""Customer (tenant) management against real PostgreSQL + Redis (docs/admin/tenants.md, migration
0032): create by link (the admin never sets a password), suspend/archive refuse sign-in, module
overrides never open an active module, custom limits are enforced, the admin endpoints return
metadata only, the export file is readable only by its customer, and roles without
tenants.manage are refused."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import select, update
from sqlalchemy.exc import DBAPIError

from guardhub_api.billing import service as billing
from guardhub_api.common.errors import UnprocessableError
from guardhub_api.db.models import (
    ApiKey,
    AuditLog,
    CustomerExportFile,
    Evidence,
    Finding,
    Project,
    Scan,
    TenantModuleOverride,
    User,
)
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.findings.contract_gen import ACTIVE_CHECK_IDS, SITE_CHECK_IDS
from guardhub_api.tenants import exports
from guardhub_api.tenants import policy as tenant_policy

from .admin_helpers import fresh_code, settle
from .conftest import new_client, signed_in
from .test_active import make_admin

CUSTOMERS = "/api/v1/admin/customers"


@pytest.fixture(autouse=True)
async def _fresh_rate_limits(redis: Redis) -> AsyncIterator[None]:
    """The `redis` fixture empties the test Redis first, so the per-IP sign-up limiter (5 per
    hour, shared by the whole suite's default client IP) starts at zero for every test here.
    The production limiter is unchanged."""
    yield


PASSWORD = "a-Strong-passphrase-42"


async def _user_id(email: str) -> uuid.UUID:
    async with db_session(DbContext.system()) as session:
        return (await session.execute(select(User.id).where(User.email == email))).scalar_one()


async def _actions(target: str) -> list[str]:
    async with db_session(DbContext.system()) as session:
        rows = await session.execute(select(AuditLog.action).where(AuditLog.target == target))
        return list(rows.scalars().all())


async def _set_admin_role(email: str, role: str) -> None:
    async with db_session(DbContext.system()) as session:
        await session.execute(update(User).where(User.email == email).values(admin_role=role))


async def _hold(client: httpx.AsyncClient, admin: str, user_id: uuid.UUID, verb: str) -> httpx.Response:
    r = await client.post(
        f"{CUSTOMERS}/{user_id}/{verb}", json={"reason": f"test {verb}", "code": await fresh_code(admin)}
    )
    return await settle(r)


async def test_create_by_link_and_the_admin_never_sets_a_password(client: httpx.AsyncClient) -> None:
    await make_admin(client)
    direct = f"direct-{uuid.uuid4().hex[:8]}@example.com"
    r = await client.post(
        CUSTOMERS, json={"email": direct, "mode": "direct", "display_name": "Ada", "company": "Acme"}
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["customer_id"] and body["link"].split("token=")[1].startswith("ghc_")
    assert "password" not in json.dumps(body).lower().replace("set-password", "")
    token = body["link"].split("token=")[1]
    customer_id = uuid.UUID(body["customer_id"])

    detail = (await client.get(f"{CUSTOMERS}/{customer_id}")).json()
    assert detail["password_set"] is False and detail["company"] == "Acme" and detail["status"] == "active"

    async with new_client("198.51.100.61") as person:
        # no usable password until the link is used
        r = await person.post("/api/v1/auth/login", json={"email": direct, "password": PASSWORD})
        assert r.status_code == 401
        check = await person.post("/api/v1/auth/customer-invite/check", json={"token": token})
        assert check.status_code == 200 and check.json() == {"email": direct, "mode": "direct"}
        r = await person.post(
            "/api/v1/auth/customer-invite/accept", json={"token": token, "password": "short"}
        )
        assert r.status_code == 422 and r.json()["error"]["code"] == "weak_password"
        r = await person.post(
            "/api/v1/auth/customer-invite/accept", json={"token": token, "password": PASSWORD}
        )
        assert r.status_code == 200, r.text
        again = await person.post(
            "/api/v1/auth/customer-invite/accept", json={"token": token, "password": PASSWORD}
        )
        assert again.status_code == 404 and again.json()["error"]["code"] == "customer_invite_invalid"
        r = await person.post("/api/v1/auth/login", json={"email": direct, "password": PASSWORD})
        assert r.status_code == 200 and r.json()["mfa"] == "setup_required"

    invited = f"invited-{uuid.uuid4().hex[:8]}@example.com"
    r = await client.post(CUSTOMERS, json={"email": invited, "mode": "invite"})
    assert r.status_code == 201 and r.json()["customer_id"] is None
    token = r.json()["link"].split("token=")[1]
    async with new_client("198.51.100.62") as person:
        r = await person.post(
            "/api/v1/auth/customer-invite/accept", json={"token": token, "password": PASSWORD, "locale": "tr"}
        )
        assert r.status_code == 200, r.text
    new_id = await _user_id(invited)
    assert "tenant.invite_accepted" in await _actions(str(new_id))
    assert "tenant.created" in await _actions(str(customer_id))
    r = await client.post(CUSTOMERS, json={"email": invited, "mode": "invite"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "email_taken"
    listed = {row["email"] for row in (await client.get(CUSTOMERS)).json()}
    assert {direct, invited} <= listed


async def test_suspended_and_archived_customers_cannot_sign_in(client: httpx.AsyncClient) -> None:
    admin = await make_admin(client)
    async with new_client("198.51.100.63") as customer:
        email, _ = await signed_in(customer)
        user_id = await _user_id(email)
        r = await client.post(f"{CUSTOMERS}/{user_id}/suspend", json={"reason": "x", "code": None})
        assert r.status_code == 422 and r.json()["error"]["code"] == "reason_required", r.text
        r = await _hold(client, admin, user_id, "suspend")
        assert r.status_code == 200, r.text
        assert (await customer.get("/api/v1/auth/me")).status_code == 401  # sessions ended
        r = await customer.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
        assert r.status_code == 403 and r.json()["error"]["code"] == "account_suspended"
        # Users → Enable cannot bypass the critical action
        r = await client.post(f"/api/v1/admin/people/{user_id}/enable")
        assert r.status_code == 409 and r.json()["error"]["code"] == "tenant_held"
        assert (await client.get(f"{CUSTOMERS}/{user_id}")).json()["suspended_reason"] == "test suspend"

        assert (await _hold(client, admin, user_id, "unsuspend")).status_code == 200
        r = await customer.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
        assert r.status_code == 200

        assert (await _hold(client, admin, user_id, "archive")).status_code == 200
        r = await customer.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
        assert r.status_code == 403 and r.json()["error"]["code"] == "account_archived"
        default_ids = {row["id"] for row in (await client.get(CUSTOMERS)).json()}
        archived_ids = {
            row["id"] for row in (await client.get(CUSTOMERS, params={"archived": "true"})).json()
        }
        assert str(user_id) not in default_ids and str(user_id) in archived_ids
        async with db_session(DbContext.system()) as session:  # data kept, never deleted
            assert await session.get(User, user_id) is not None

        assert (await _hold(client, admin, user_id, "unarchive")).status_code == 200
        r = await customer.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
        assert r.status_code == 200
    actions = await _actions(str(user_id))
    for a in ("tenant.suspended", "tenant.unsuspended", "tenant.archived", "tenant.unarchived"):
        assert a in actions


async def test_a_lift_never_undoes_an_earlier_plain_disable(client: httpx.AsyncClient) -> None:
    admin = await make_admin(client)
    async with new_client("198.51.100.64") as customer:
        email, _ = await signed_in(customer)
    user_id = await _user_id(email)
    r = await client.post(f"/api/v1/admin/people/{user_id}/disable", json={"reason": "fraud"})
    assert r.status_code == 200, r.text
    r = await _hold(client, admin, user_id, "suspend")
    assert r.status_code == 200, r.text
    r = await _hold(client, admin, user_id, "unsuspend")
    assert r.status_code == 200, r.text
    assert (await client.get(f"{CUSTOMERS}/{user_id}")).json()["status"] == "disabled"


async def test_an_override_cannot_enable_an_active_module(client: httpx.AsyncClient) -> None:
    await make_admin(client)
    async with new_client("198.51.100.65") as customer:
        email, _ = await signed_in(customer)
    user_id = await _user_id(email)
    active = ACTIVE_CHECK_IDS[0]
    for enabled in (True, False):
        r = await client.put(f"{CUSTOMERS}/{user_id}/modules/{active}", json={"enabled": enabled})
        assert r.status_code == 422 and r.json()["error"]["code"] == "override_active_module"
    # and the database refuses such a row even if code were bypassed
    with pytest.raises(DBAPIError):
        async with db_session(DbContext.system()) as session:
            session.add(TenantModuleOverride(user_id=user_id, module_key=active, enabled=True))
    # a forged ON override would still never reach a scan
    checks = tenant_policy.apply_overrides(
        [*SITE_CHECK_IDS, *ACTIVE_CHECK_IDS], [SITE_CHECK_IDS[0]], {active: True}, lambda _k: True
    )
    assert active not in checks
    rows = (await client.get(f"{CUSTOMERS}/{user_id}/modules")).json()
    row = next(m for m in rows if m["key"] == active)
    assert row["is_active"] and not row["can_enable"] and not row["effective"]


async def test_an_off_override_removes_a_module_from_scans(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    await make_admin(client)
    async with new_client("198.51.100.66") as customer:
        email, _ = await signed_in(customer)
    user_id = await _user_id(email)
    first, second = SITE_CHECK_IDS[0], SITE_CHECK_IDS[1]
    r = await client.put(f"{CUSTOMERS}/{user_id}/modules/{first}", json={"enabled": False})
    assert r.status_code == 200, r.text
    assert await tenant_policy.checks_for(user_id, SITE_CHECK_IDS, [first, second]) == [second]
    monkeypatch.setattr(tenant_policy.accuracy, "may_enable", lambda _k: False)
    r = await client.put(f"{CUSTOMERS}/{user_id}/modules/{second}", json={"enabled": True})
    assert r.status_code == 422 and r.json()["error"]["code"] == "override_gate_not_met"
    r = await client.put(f"{CUSTOMERS}/{user_id}/modules/{first}", json={"enabled": None})
    assert r.status_code == 200
    assert await tenant_policy.checks_for(user_id, SITE_CHECK_IDS, [first, second]) == [first, second]
    assert "tenant.module_override" in await _actions(str(user_id))


async def test_custom_limits_are_enforced(client: httpx.AsyncClient) -> None:
    await make_admin(client)
    async with new_client("198.51.100.67") as customer:
        email, _ = await signed_in(customer)
        user_id = await _user_id(email)
        r = await client.put(
            f"{CUSTOMERS}/{user_id}/limits",
            json={"max_sites": 1, "scans_per_day": 0, "concurrent_scans": None},
        )
        assert r.status_code == 200, r.text
        usage = r.json()
        assert usage["effective"]["max_sites"] == 1 and usage["custom"]["concurrent_scans"] is None
        assert usage["remaining"]["max_sites"] == 1 and usage["remaining"]["scans_per_day"] == 0
        r = await customer.post("/api/v1/projects", json={"name": "A", "target_url": "a-limit.example"})
        assert r.status_code == 201
        r = await customer.post("/api/v1/projects", json={"name": "B", "target_url": "b-limit.example"})
        assert r.status_code == 422 and r.json()["error"]["code"] == "plan_limit_sites"
        async with db_session(DbContext.system()) as session:
            with pytest.raises(UnprocessableError) as exc:
                await billing.check_manual_scan(session, user_id)
        assert exc.value.code == "plan_limit_scans_per_day"
        assert (await customer.get("/api/v1/billing")).json()["limits"]["max_sites"] == 1
        r = await client.put(f"{CUSTOMERS}/{user_id}/limits", json={})
        assert r.status_code == 200 and r.json()["custom"]["max_sites"] is None
    assert "tenant.limits" in await _actions(str(user_id))


async def test_admin_endpoints_never_return_finding_content(client: httpx.AsyncClient) -> None:
    await make_admin(client)
    async with new_client("198.51.100.68") as customer:
        email, _ = await signed_in(customer)
    user_id = await _user_id(email)
    marker = f"SECRET-{uuid.uuid4().hex}"
    async with db_session(DbContext.system()) as session:
        project = Project(
            user_id=user_id,
            name="Shop",
            target_url=f"https://{marker.lower()}.example",
            verification_token="t",
        )
        session.add(project)
        await session.flush()
        scan = Scan(
            project_id=project.id,
            user_id=user_id,
            target_url=f"https://{marker.lower()}.example",
            status="done",
            public_token_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
        )
        session.add(scan)
        await session.flush()
        finding = Finding(
            scan_id=scan.id,
            check_id="info_leak",
            finding_key="k",
            severity="high",
            title_key=f"t.{marker}",
            plain_summary="s",
            fix_guidance="f",
            params={"value": marker},
            fingerprint=marker,
            status="open",
        )
        session.add(finding)
        await session.flush()
        session.add(
            Evidence(finding_id=finding.id, kind="http_response", location=marker, redacted_payload=marker)
        )
    detail = await client.get(f"{CUSTOMERS}/{user_id}")
    assert detail.status_code == 200
    assert detail.json()["open_findings"] == 1 and detail.json()["findings_by_severity"]["high"] == 1
    for path in ("", "/modules", "/access", "/exports", "/activity"):
        r = await client.get(f"{CUSTOMERS}/{user_id}{path}")
        assert r.status_code == 200, (path, r.text)
        assert marker not in r.text and marker.lower() not in r.text, path
    r = await client.get(CUSTOMERS)
    assert marker not in r.text and marker.lower() not in r.text


async def test_access_revoke_keys_and_end_sessions(client: httpx.AsyncClient) -> None:
    await make_admin(client)
    async with new_client("198.51.100.69") as customer:
        email, _ = await signed_in(customer)
        user_id = await _user_id(email)
        async with db_session(DbContext.system()) as session:
            for n in range(2):
                session.add(
                    ApiKey(
                        user_id=user_id,
                        name=f"ci-{n}",
                        prefix=f"ghk_{n:08d}",
                        key_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
                        scopes=["scans:read"],
                        expires_at=datetime.now(UTC) + timedelta(days=30),
                    )
                )
        access = (await client.get(f"{CUSTOMERS}/{user_id}/access")).json()
        assert len(access["api_keys"]) == 2 and access["sessions"]
        assert all("key_hash" not in k for k in access["api_keys"])
        one = access["api_keys"][0]["id"]
        r = await client.post(f"{CUSTOMERS}/{user_id}/api-keys/{one}/revoke")
        assert r.status_code == 200 and r.json() == {"revoked": 1}
        r = await client.post(f"{CUSTOMERS}/{user_id}/api-keys/revoke-all")
        assert r.status_code == 200 and r.json() == {"revoked": 1}
        r = await client.post(f"{CUSTOMERS}/{user_id}/sessions/end")
        assert r.status_code == 200 and r.json()["sessions_ended"] >= 1
        assert (await customer.get("/api/v1/auth/me")).status_code == 401
    actions = await _actions(str(user_id))
    assert actions.count("tenant.api_keys_revoked") == 2 and "tenant.sessions_ended" in actions


async def test_an_export_reaches_only_the_customer(client: httpx.AsyncClient, redis: Redis) -> None:
    admin = await make_admin(client)
    admin_id = await _user_id(admin)
    async with new_client("198.51.100.70") as customer, new_client("198.51.100.71") as other:
        email, _ = await signed_in(customer)
        await signed_in(other)
        user_id = await _user_id(email)
        r = await client.post(f"{CUSTOMERS}/{user_id}/exports")
        assert r.status_code == 202, r.text
        export_id = uuid.UUID(r.json()["id"])
        assert r.json()["status"] in ("pending", "failed")
        if r.json()["status"] == "pending":
            assert await exports.build(export_id) == "ready"
            listed = (await client.get(f"{CUSTOMERS}/{user_id}/exports")).json()
            assert listed[0]["status"] == "ready" and listed[0]["size_bytes"] > 0
            # the admin context can never read the file, not even directly
            async with db_session(DbContext(role="admin", user_id=admin_id)) as session:
                assert await session.get(CustomerExportFile, export_id) is None
            r = await customer.get(f"/api/v1/exports/{export_id}/download")
            assert r.status_code == 200 and r.json()["format"] == exports.FORMAT
            assert r.json()["account"]["email"] == email
            assert (await other.get(f"/api/v1/exports/{export_id}/download")).status_code == 404
            assert (await client.get(f"/api/v1/exports/{export_id}/download")).status_code == 404
            assert await exports.purge_expired(datetime.now(UTC) + timedelta(days=8)) >= 1
            assert (await customer.get(f"/api/v1/exports/{export_id}/download")).status_code == 404
    assert "tenant.export_requested" in await _actions(str(user_id))


async def test_roles_without_tenants_manage_are_refused(client: httpx.AsyncClient) -> None:
    support = await make_admin(client)
    await _set_admin_role(support, "support")
    async with new_client("198.51.100.72") as customer:
        email, _ = await signed_in(customer)
    user_id = await _user_id(email)
    assert (await client.get(CUSTOMERS)).status_code == 200  # tenants.view
    assert (await client.get(f"{CUSTOMERS}/{user_id}")).status_code == 200
    for method, path, body in (
        ("POST", CUSTOMERS, {"email": "x@example.com", "mode": "invite"}),
        ("PATCH", f"{CUSTOMERS}/{user_id}", {"company": "X"}),
        ("PUT", f"{CUSTOMERS}/{user_id}/limits", {"max_sites": 1}),
        ("POST", f"{CUSTOMERS}/{user_id}/suspend", {"reason": "abuse", "code": "123456"}),
        ("POST", f"{CUSTOMERS}/{user_id}/exports", None),
        ("POST", f"{CUSTOMERS}/{user_id}/sessions/end", None),
    ):
        r = await client.request(method, path, json=body)
        assert r.status_code == 403 and r.json()["error"]["code"] == "permission_denied", (path, r.text)
    await _set_admin_role(support, "analyst")
    assert (await client.get(CUSTOMERS)).status_code == 403
    async with new_client("198.51.100.73") as plain:
        await signed_in(plain)
        assert (await plain.get(CUSTOMERS)).status_code == 404  # the console stays undiscoverable
