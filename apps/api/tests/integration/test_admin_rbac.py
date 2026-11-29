"""Admin RBAC against real PostgreSQL + Redis (migration 0031, docs/admin/rbac.md): console roles
re-read per request, the users guard for admin_role, step-up MFA + approvals with the two-person
rule, the sole-approver case, expiry, and the kill switch that still arms in one click."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError

from guardhub_api.auth import rbac
from guardhub_api.db.models import AdminApproval, AuditLog, User
from guardhub_api.db.session import DbContext, db_session

from .admin_helpers import admin_secret, fresh_code
from .conftest import new_client, signed_in
from .test_active import make_admin

ADMIN = "/api/v1/admin"


@pytest.fixture(autouse=True)
async def _fresh_rate_limits(redis: Redis) -> AsyncIterator[None]:
    yield


async def _set_admin_role(user_id: uuid.UUID, role: str | None) -> None:
    async with db_session(DbContext.system()) as session:
        await session.execute(update(User).where(User.id == user_id).values(admin_role=role))


async def _audit(target: str) -> list[AuditLog]:
    async with db_session(DbContext.system()) as session:
        rows = await session.execute(select(AuditLog).where(AuditLog.target == target).order_by(AuditLog.id))
        return list(rows.scalars().all())


async def _park_others(keep: list[uuid.UUID]) -> list[uuid.UUID]:
    async with db_session(DbContext.system()) as session:
        rows = await session.execute(
            update(User)
            .where(User.role == "admin", User.disabled_at.is_(None), User.id.not_in(keep))
            .values(disabled_at=datetime.now(UTC))
            .returning(User.id)
        )
        return list(rows.scalars().all())


async def _unpark(ids: list[uuid.UUID]) -> None:
    if ids:
        async with db_session(DbContext.system()) as session:
            await session.execute(update(User).where(User.id.in_(ids)).values(disabled_at=None))


async def test_promoted_admin_is_super_admin_and_sees_its_permissions(client: httpx.AsyncClient) -> None:
    email = await make_admin(client)
    r = await client.get(f"{ADMIN}/me")
    assert r.status_code == 200, r.text
    me = r.json()
    assert me["email"] == email and me["admin_role"] == "super_admin"
    assert set(me["permissions"]) == set(rbac.PERMISSIONS)
    assert me["critical"]["admin.role_assign"] == "roles.assign"
    users = (await client.get(f"{ADMIN}/users?limit=200")).json()
    assert next(u for u in users if u["email"] == email)["admin_role"] == "super_admin"


async def test_the_console_role_is_reread_on_every_request(client: httpx.AsyncClient, redis: Redis) -> None:
    email = await make_admin(client)
    user_id, _ = await admin_secret(email)
    await _set_admin_role(user_id, "analyst")
    assert (await client.get(f"{ADMIN}/findings")).status_code == 200
    r = await client.get(f"{ADMIN}/billing")
    assert r.status_code == 403 and r.json()["error"]["code"] == "permission_denied"
    r = await client.put(f"{ADMIN}/config/settings/flags.public_scan", json={"value": False})
    assert r.status_code == 403
    # arming the kill switch: one click, no code, for every console role
    r = await client.post(f"{ADMIN}/active/kill", json={"engaged": True})
    assert r.status_code == 200 and await redis.exists("gh:active:kill") == 1
    r = await client.post(
        f"{ADMIN}/active/kill", json={"engaged": False, "reason": "resume", "code": await fresh_code(email)}
    )
    assert r.status_code == 403 and r.json()["error"]["code"] == "permission_denied"
    assert await redis.exists("gh:active:kill") == 1  # an analyst cannot release it
    await _set_admin_role(user_id, None)  # an admin without a console role: nothing
    assert (await client.get(f"{ADMIN}/overview")).status_code == 403
    async with new_client("198.51.100.240") as customer:
        await signed_in(customer)
        assert (await customer.get(f"{ADMIN}/me")).status_code == 404  # still undiscoverable


async def test_admin_role_changes_only_in_a_privileged_context(client: httpx.AsyncClient) -> None:
    email, _ = await signed_in(client)
    async with db_session(DbContext.system()) as session:
        user_id = (await session.execute(select(User.id).where(User.email == email))).scalar_one()
    with pytest.raises(DBAPIError, match="admin or system context"):
        async with db_session(DbContext(role="user", user_id=user_id)) as session:
            await session.execute(
                text("UPDATE users SET admin_role = 'analyst' WHERE id = :id"), {"id": user_id}
            )
    with pytest.raises(DBAPIError, match="users_admin_role_check"):  # only an admin has a console role
        async with db_session(DbContext.system()) as session:
            await session.execute(
                text("UPDATE users SET admin_role = 'analyst' WHERE id = :id"), {"id": user_id}
            )


async def test_two_person_rule_for_a_role_change(client: httpx.AsyncClient) -> None:
    requester = await make_admin(client)
    async with new_client("198.51.100.241") as subject_c, new_client("198.51.100.242") as approver_c:
        subject = await make_admin(subject_c)
        approver = await make_admin(approver_c)
        subject_id, _ = await admin_secret(subject)
        url = f"{ADMIN}/people/{subject_id}/admin-role"

        r = await client.patch(url, json={"admin_role": "analyst", "reason": "least privilege"})
        assert r.status_code == 403 and r.json()["error"]["code"] == "step_up_required"
        r = await client.patch(
            url, json={"admin_role": "analyst", "reason": "least privilege", "code": "000000"}
        )
        assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_totp"
        body = {"admin_role": "analyst", "reason": "least privilege", "code": await fresh_code(requester)}
        r = await client.patch(url, json=body)
        assert r.status_code == 202, r.text  # another eligible admin exists: it waits
        approval = r.json()["approval"]
        assert approval["status"] == "pending" and approval["payload"] == {"admin_role": "analyst"}
        r = await client.patch(url, json={**body, "code": await fresh_code(requester)})
        assert r.status_code == 409 and r.json()["error"]["code"] == "approval_pending"

        decide = f"{ADMIN}/approvals/{approval['id']}/approve"
        r = await client.post(decide, json={"code": await fresh_code(requester)})
        assert r.status_code == 403 and r.json()["error"]["code"] == "self_approval_forbidden"
        r = await subject_c.post(decide, json={"code": await fresh_code(subject)})
        assert r.status_code == 403 and r.json()["error"]["code"] == "subject_cannot_approve"
        r = await approver_c.post(decide, json={})
        assert r.status_code == 403 and r.json()["error"]["code"] == "step_up_required"
        r = await approver_c.post(decide, json={"code": await fresh_code(approver)})
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "executed"
        assert (await subject_c.get(f"{ADMIN}/me")).json()["admin_role"] == "analyst"
        r = await approver_c.post(decide, json={"code": await fresh_code(approver)})
        assert r.status_code == 409 and r.json()["error"]["code"] == "approval_not_pending"

    actions = [a.action for a in await _audit(approval["id"])]
    assert actions == ["approval.requested", "approval.approved", "approval.executed"]
    changed = [a for a in await _audit(str(subject_id)) if a.action == "user.admin_role_changed"]
    assert changed and changed[-1].metadata_["to"] == "analyst"
    assert changed[-1].metadata_["sole_approver"] == "false"
    assert changed[-1].metadata_["approval"] == approval["id"]


async def test_sole_approver_acts_at_once_with_a_fresh_code(client: httpx.AsyncClient) -> None:
    requester = await make_admin(client)
    async with new_client("198.51.100.243") as subject_c:
        subject = await make_admin(subject_c)
    requester_id, _ = await admin_secret(requester)
    subject_id, _ = await admin_secret(subject)
    parked = await _park_others([requester_id, subject_id])
    try:
        r = await client.patch(
            f"{ADMIN}/people/{subject_id}/admin-role",
            json={"admin_role": "scan_operator", "reason": "ops rota", "code": await fresh_code(requester)},
        )
        assert r.status_code == 200, r.text  # the only eligible approver: approved and done
        assert r.json() == {"id": str(subject_id), "admin_role": "scan_operator"}
    finally:
        await _unpark(parked)
    async with db_session(DbContext.system()) as session:
        row = (
            (
                await session.execute(
                    select(AdminApproval)
                    .where(AdminApproval.target == str(subject_id))
                    .order_by(AdminApproval.requested_at.desc())
                )
            )
            .scalars()
            .first()
        )
    assert row is not None and row.status == "executed" and row.decided_by == requester_id
    approved = [a for a in await _audit(str(row.id)) if a.action == "approval.approved"]
    assert approved and approved[0].metadata_["sole_approver"] == "true"


async def test_a_pending_approval_expires_and_can_be_rejected(
    client: httpx.AsyncClient, redis: Redis
) -> None:
    requester = await make_admin(client)
    async with new_client("198.51.100.244") as approver_c:
        approver = await make_admin(approver_c)
        await client.post(f"{ADMIN}/active/kill", json={"engaged": True})
        r = await client.post(
            f"{ADMIN}/active/kill",
            json={"engaged": False, "reason": "drill over", "code": await fresh_code(requester)},
        )
        assert r.status_code == 202, r.text
        first = r.json()["approval"]["id"]
        async with db_session(DbContext.system()) as session:
            await session.execute(
                update(AdminApproval)
                .where(AdminApproval.id == uuid.UUID(first))
                .values(expires_at=datetime.now(UTC) - timedelta(minutes=1))
            )
        r = await approver_c.post(
            f"{ADMIN}/approvals/{first}/approve", json={"code": await fresh_code(approver)}
        )
        assert r.status_code == 409 and r.json()["error"]["code"] == "approval_expired"
        assert await redis.exists("gh:active:kill") == 1  # still stopped

        r = await client.post(
            f"{ADMIN}/active/kill",
            json={"engaged": False, "reason": "drill over", "code": await fresh_code(requester)},
        )
        second = r.json()["approval"]["id"]
        r = await approver_c.post(
            f"{ADMIN}/approvals/{second}/reject", json={"code": await fresh_code(approver)}
        )
        assert r.status_code == 200 and r.json()["status"] == "rejected"
        assert await redis.exists("gh:active:kill") == 1
        listed = (await approver_c.get(f"{ADMIN}/approvals")).json()
        states = {a["id"]: a["status"] for a in listed}
        assert states[first] == "expired" and states[second] == "rejected"
    assert [a.action for a in await _audit(first)][-1] == "approval.expired"
    assert [a.action for a in await _audit(second)][-1] == "approval.rejected"
