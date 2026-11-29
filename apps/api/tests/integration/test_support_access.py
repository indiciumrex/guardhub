"""Support access against real PostgreSQL + Redis (docs/admin/support-access.md, migration 0033).

The database is the boundary: a `support` context sees one customer's scan content only while
the named grant is approved, unexpired, unrevoked and was requested by this admin, never another
customer's, never the admin's own rows, and it can never write. On top of that, the API flow:
step-up + approval, the read-only customer view, auditing of every read, revoke, expiry, and
what the customer is shown (never the admin)."""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import delete, func, insert, select, text, update
from sqlalchemy.exc import DBAPIError

from guardhub_api.admin import support
from guardhub_api.config import get_settings
from guardhub_api.db.models import (
    AuditLog,
    Evidence,
    Finding,
    Project,
    Scan,
    SupportGrant,
    TargetVerification,
    User,
)
from guardhub_api.db.session import DbContext, db_session

from .admin_helpers import approve_as_second_admin, fresh_code, settle
from .conftest import new_client, signed_in
from .test_active import make_admin

ADMIN = "/api/v1/admin"
CONTENT = (Project, Scan, Finding, Evidence, TargetVerification)


@dataclass
class Tenant:
    user_id: uuid.UUID
    project_id: uuid.UUID
    scan_id: uuid.UUID
    marker: str


async def _new_user(role: str = "user", admin_role: str | None = None) -> uuid.UUID:
    async with db_session(DbContext.system()) as session:
        user = User(
            email=f"{role}-{uuid.uuid4().hex[:10]}@example.com",
            password_hash="!unset:test",
            role=role,
            admin_role=admin_role,
            totp_enabled=role == "admin",
        )
        session.add(user)
        await session.flush()
        return user.id


async def _seed(user_id: uuid.UUID) -> Tenant:
    """One project, scan, finding, evidence and target verification owned by `user_id`."""
    marker = f"MARK-{uuid.uuid4().hex}"
    evidence_id = uuid.uuid4()
    cipher = get_settings().keyring
    async with db_session(DbContext.system()) as session:
        project = Project(
            user_id=user_id,
            name="Shop",
            target_url=f"https://{marker.lower()}.example",
            verification_token="t",
        )
        session.add(project)
        await session.flush()
        verification = TargetVerification(
            user_id=user_id,
            target_origin=project.target_url,
            token="t",
            expires_at=datetime.now(UTC) + timedelta(days=1),
        )
        session.add(verification)
        scan = Scan(
            project_id=project.id,
            user_id=user_id,
            target_url=project.target_url,
            status="done",
            checks=["info_leak"],
            public_token_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
        )
        session.add(scan)
        await session.flush()
        finding = Finding(
            scan_id=scan.id,
            check_id="info_leak",
            finding_key="server_version",
            severity="high",
            title_key="t",
            plain_summary="s",
            fix_guidance="f",
            params={},
            fingerprint=marker,
            evidence_ref=evidence_id,
            status="open",
        )
        session.add(finding)
        await session.flush()
        session.add(
            Evidence(
                id=evidence_id,
                finding_id=finding.id,
                kind="http_response",
                location=f"https://{marker.lower()}.example/",
                redacted_payload=cipher.encrypt(marker, associated_data=str(evidence_id).encode()),
            )
        )
        return Tenant(user_id=user_id, project_id=project.id, scan_id=scan.id, marker=marker)


async def _grant(
    tenant: uuid.UUID,
    requester: uuid.UUID,
    *,
    approved: bool = True,
    started: timedelta = timedelta(minutes=-1),
    minutes: int = 30,
    revoked: bool = False,
) -> uuid.UUID:
    now = datetime.now(UTC)
    starts = now + started
    async with db_session(DbContext.system()) as session:
        grant = SupportGrant(
            tenant_id=tenant,
            requested_by=requester,
            reason="customer asked about a finding",
            scope="read",
            duration_minutes=minutes,
            approved_by=requester if approved else None,
            approved_at=starts if approved else None,
            starts_at=starts if approved else None,
            expires_at=starts + timedelta(minutes=minutes) if approved else None,
            revoked_at=now if revoked else None,
        )
        session.add(grant)
        await session.flush()
        return grant.id


async def _visible(ctx: DbContext) -> dict[str, int]:
    out: dict[str, int] = {}
    async with db_session(ctx) as session:
        for model in CONTENT:
            out[model.__tablename__] = int(
                (await session.execute(select(func.count()).select_from(model))).scalar_one()
            )
    return out


async def _owned_rows(user_id: uuid.UUID) -> dict[str, int]:
    """What the customer themself sees (their own RLS context)."""
    return await _visible(DbContext(role="user", user_id=user_id))


NOTHING = {m.__tablename__: 0 for m in CONTENT}


# ---- the database boundary ----


async def test_support_context_is_not_privileged() -> None:
    admin = await _new_user("admin", "support")
    async with db_session(DbContext.support(admin, uuid.uuid4())) as session:
        row = (
            await session.execute(text("SELECT app_role(), app_is_privileged(), app_support_tenant()"))
        ).one()
        assert tuple(row) == ("support", False, None)
        # neither the grants table nor the audit log is readable from a support context
        assert (await session.execute(select(func.count()).select_from(SupportGrant))).scalar_one() == 0
        assert (await session.execute(select(func.count()).select_from(AuditLog))).scalar_one() == 0


async def test_no_grant_and_unusable_grants_show_nothing() -> None:
    admin = await _new_user("admin", "support")
    tenant = await _seed(await _new_user())
    assert await _visible(DbContext.support(admin, uuid.uuid4())) == NOTHING  # no such grant
    unapproved = await _grant(tenant.user_id, admin, approved=False)
    expired = await _grant(tenant.user_id, admin, started=timedelta(minutes=-60), minutes=15)
    future = await _grant(tenant.user_id, admin, started=timedelta(minutes=10))
    revoked = await _grant(tenant.user_id, admin, revoked=True)
    for grant in (unapproved, expired, future, revoked):
        assert await _visible(DbContext.support(admin, grant)) == NOTHING, grant
    # a malformed grant setting is simply "no grant"
    async with db_session(DbContext(role="support", user_id=admin)) as session:
        await session.execute(text("SELECT set_config('app.support_grant', 'not-a-uuid', true)"))
        assert (await session.execute(select(func.count()).select_from(Project))).scalar_one() == 0


async def test_an_active_grant_shows_exactly_its_customer_to_its_requester() -> None:
    admin = await _new_user("admin", "support")
    other_admin = await _new_user("admin", "super_admin")
    a = await _seed(await _new_user())
    b = await _seed(await _new_user())
    own = await _seed(admin)  # rows tied to the admin's own account: never via a support context
    grant = await _grant(a.user_id, admin)

    seen = await _visible(DbContext.support(admin, grant))
    assert seen == await _owned_rows(a.user_id)
    assert seen == {m.__tablename__: 1 for m in CONTENT}
    async with db_session(DbContext.support(admin, grant)) as session:
        owners = set((await session.execute(select(Project.user_id))).scalars().all())
        assert owners == {a.user_id}
        for tenant in (b, own):
            assert await session.get(Scan, tenant.scan_id) is None
            assert (
                await session.execute(
                    select(func.count()).select_from(Finding).where(Finding.scan_id == tenant.scan_id)
                )
            ).scalar_one() == 0
    # another admin holding the same grant id gets nothing; the grant means nothing outside the
    # support role either
    assert await _visible(DbContext.support(other_admin, grant)) == NOTHING
    async with db_session(DbContext(role="user", user_id=admin, support_grant=grant)) as session:
        assert await session.get(Scan, a.scan_id) is None


async def test_a_support_context_never_writes() -> None:
    admin = await _new_user("admin", "support")
    a = await _seed(await _new_user())
    grant = await _grant(a.user_id, admin)
    ctx = DbContext.support(admin, grant)

    with pytest.raises(DBAPIError):  # INSERT: refused by the restrictive policy
        async with db_session(ctx) as session:
            await session.execute(
                insert(Project).values(
                    user_id=a.user_id, name="x", target_url="https://x.example", verification_token="t"
                )
            )
    with pytest.raises(DBAPIError):  # not even a row for the admin's own account
        async with db_session(ctx) as session:
            await session.execute(
                insert(Project).values(
                    user_id=admin, name="x", target_url="https://y.example", verification_token="t"
                )
            )
    with pytest.raises(DBAPIError):
        async with db_session(ctx) as session:
            await session.execute(
                insert(Finding).values(
                    scan_id=a.scan_id, check_id="x", finding_key="k", severity="low", title_key="t",
                    plain_summary="s", fix_guidance="f", fingerprint=uuid.uuid4().hex,
                )
            )  # fmt: skip
    async with db_session(ctx) as session:  # UPDATE / DELETE match no row at all
        assert (
            await session.execute(update(Scan).where(Scan.id == a.scan_id).values(status="failed"))
        ).rowcount == 0
        assert (await session.execute(update(Project).values(name="changed"))).rowcount == 0
        assert (await session.execute(delete(Evidence))).rowcount == 0
        assert (await session.execute(delete(Finding))).rowcount == 0
        assert (await session.execute(delete(Project))).rowcount == 0
    async with db_session(DbContext.system()) as session:
        assert (await session.get(Scan, a.scan_id)).status == "done"  # type: ignore[union-attr]
        assert (await session.get(Project, a.project_id)).name == "Shop"  # type: ignore[union-attr]
    with pytest.raises(DBAPIError):  # and the grant itself cannot be extended from a support context
        async with db_session(ctx) as session:
            await session.execute(
                insert(SupportGrant).values(
                    tenant_id=a.user_id, requested_by=admin, reason="x" * 20, duration_minutes=30
                )
            )


# ---- the API flow ----


async def _request(
    client: httpx.AsyncClient, admin: str, user_id: uuid.UUID, minutes: int = 30
) -> httpx.Response:
    return await client.post(
        f"{ADMIN}/customers/{user_id}/support-access",
        json={
            "reason": "customer asked about a finding",
            "duration_minutes": minutes,
            "code": await fresh_code(admin),
        },
    )


async def _my_grant(client: httpx.AsyncClient, user_id: uuid.UUID) -> dict[str, object]:
    rows = (await client.get(f"{ADMIN}/customers/{user_id}/support-access")).json()
    mine = [g for g in rows if g["mine"]]
    assert mine, rows
    return mine[0]


async def _actions(target: uuid.UUID) -> list[str]:
    async with db_session(DbContext.system()) as session:
        rows = await session.execute(select(AuditLog.action).where(AuditLog.target == str(target)))
        return list(rows.scalars().all())


async def test_request_approve_view_revoke(client: httpx.AsyncClient) -> None:
    admin = await make_admin(client)
    async with new_client("198.51.100.81") as customer:
        email, _ = await signed_in(customer)
        async with db_session(DbContext.system()) as session:
            user_id = (await session.execute(select(User.id).where(User.email == email))).scalar_one()
        tenant = await _seed(user_id)
        path = f"{ADMIN}/customers/{user_id}/support-access"

        r = await client.post(path, json={"reason": "customer asked", "duration_minutes": 30})
        assert r.status_code == 422 and r.json()["error"]["code"] == "support_reason_invalid"
        r = await client.post(path, json={"reason": "customer asked about it", "duration_minutes": 30})
        assert r.status_code == 403 and r.json()["error"]["code"] == "step_up_required"
        r = await client.post(path, json={"reason": "customer asked about it", "duration_minutes": 241})
        assert r.status_code == 422
        r = await client.post(path, json={"reason": "customer asked about it", "duration_minutes": 14})
        assert r.status_code == 422

        r = await settle(await _request(client, admin, user_id))
        assert r.status_code == 200, r.text
        grant = await _my_grant(client, user_id)
        assert grant["status"] == "active" and grant["scope"] == "read" and 0 < grant["seconds_left"] <= 1800
        gid = grant["id"]
        r = await _request(client, admin, user_id)
        assert r.status_code == 409 and r.json()["error"]["code"] == "support_grant_active"

        projects = await client.get(f"{ADMIN}/support/grants/{gid}/projects")
        assert projects.status_code == 200 and [p["id"] for p in projects.json()] == [str(tenant.project_id)]
        scans = await client.get(f"{ADMIN}/support/grants/{gid}/projects/{tenant.project_id}/scans")
        assert scans.status_code == 200 and [s["id"] for s in scans.json()] == [str(tenant.scan_id)]
        scan = await client.get(f"{ADMIN}/support/grants/{gid}/scans/{tenant.scan_id}")
        assert scan.status_code == 200, scan.text
        findings = scan.json()["findings"]
        assert len(findings) == 1 and findings[0]["evidence"]["redacted_payload"] == tenant.marker
        listed = (await client.get(f"{ADMIN}/support/grants")).json()
        assert listed[0]["status"] in ("active", "pending") and any(g["id"] == gid for g in listed)

        # another admin can neither use this grant nor see other customers through it
        async with new_client("198.51.100.82") as other:
            await make_admin(other)
            r = await other.get(f"{ADMIN}/support/grants/{gid}/projects")
            assert r.status_code == 403 and r.json()["error"]["code"] == "support_grant_not_yours"
        b = await _seed(await _new_user())
        r = await client.get(f"{ADMIN}/support/grants/{gid}/scans/{b.scan_id}")
        assert r.status_code == 404

        # the customer sees it: "support", the reason, until when; never the admin
        mine = await customer.get("/api/v1/account/support-access")
        assert mine.status_code == 200
        assert [g["status"] for g in mine.json()] == ["active"]
        assert (
            mine.json()[0]["by"] == "support" and mine.json()[0]["reason"] == "customer asked about a finding"
        )
        assert admin not in mine.text and str(grant["requested_by"]) not in mine.text

        r = await client.post(f"{ADMIN}/support/grants/{gid}/revoke")
        assert r.status_code == 200 and r.json()["status"] == "revoked"
        r = await client.get(f"{ADMIN}/support/grants/{gid}/projects")
        assert r.status_code == 403 and r.json()["error"]["code"] == "support_grant_inactive"
        assert (
            await _visible(DbContext.support(uuid.UUID(str(grant["requested_by"])), uuid.UUID(gid)))
            == NOTHING
        )
        assert (await customer.get("/api/v1/account/support-access")).json()[0]["status"] == "revoked"

    actions = await _actions(user_id)
    for action in ("support.requested", "support.approved", "support.revoked"):
        assert action in actions, action
    assert actions.count("support.viewed") == 3
    async with db_session(DbContext.system()) as session:
        views = (
            (
                await session.execute(
                    select(AuditLog.metadata_).where(
                        AuditLog.target == str(user_id), AuditLog.action == "support.viewed"
                    )
                )
            )
            .scalars()
            .all()
        )
    assert {v["view"] for v in views} == {"projects", "scans", "scan"} and all(
        v["grant"] == gid for v in views
    )


async def test_expiry_is_enforced_and_audited_once() -> None:
    admin = await _new_user("admin", "support")
    a = await _seed(await _new_user())
    grant = await _grant(a.user_id, admin, started=timedelta(minutes=-20), minutes=15)
    assert await _visible(DbContext.support(admin, grant)) == NOTHING
    assert await support.record_expiries() >= 1
    assert "support.expired" in await _actions(a.user_id)
    await support.record_expiries()
    assert (await _actions(a.user_id)).count("support.expired") == 1


async def test_a_support_admin_needs_a_second_admin_and_may_withdraw(client: httpx.AsyncClient) -> None:
    admin = await make_admin(client)
    async with db_session(DbContext.system()) as session:
        await session.execute(update(User).where(User.email == admin).values(admin_role="support"))
    await _new_user("admin", "security_admin")  # an eligible approver exists, so the request waits
    a = await _seed(await _new_user())
    r = await _request(client, admin, a.user_id)
    assert r.status_code == 202, r.text
    body = r.json()
    assert body["pending"] is True and body["grant"]["status"] == "pending"
    # the requester cannot approve (the support role lacks approvals and support.approve)
    r2 = await client.post(
        f"{ADMIN}/approvals/{body['approval']['id']}/approve", json={"code": await fresh_code(admin)}
    )
    assert r2.status_code == 403
    decided = await approve_as_second_admin(body["approval"]["id"], ip="198.51.100.84")
    assert decided.status_code == 200 and decided.json()["status"] == "executed", decided.text
    grant = await _my_grant(client, a.user_id)
    assert grant["status"] == "active" and grant["approved_by"] != grant["requested_by"]
    assert (await client.get(f"{ADMIN}/support/grants/{grant['id']}/projects")).status_code == 200

    b = await _seed(await _new_user())
    r = await _request(client, admin, b.user_id)
    assert r.status_code == 202
    pending = r.json()
    r = await client.post(f"{ADMIN}/support/grants/{pending['grant']['id']}/revoke")
    assert r.status_code == 200 and r.json()["status"] == "revoked"
    r = await approve_as_second_admin(pending["approval"]["id"], ip="198.51.100.85")
    assert r.status_code == 409 and r.json()["error"]["code"] == "approval_not_pending"


async def test_roles_without_support_request_are_refused(client: httpx.AsyncClient) -> None:
    admin = await make_admin(client)
    async with db_session(DbContext.system()) as session:
        await session.execute(update(User).where(User.email == admin).values(admin_role="analyst"))
    a = await _seed(await _new_user())
    r = await _request(client, admin, a.user_id)
    assert r.status_code == 403 and r.json()["error"]["code"] == "permission_denied"
    assert (await client.get(f"{ADMIN}/support/grants")).status_code == 403  # analyst lacks tenants.view
