"""Plan entitlements against real PostgreSQL + Redis (billing/entitlements.py, migration 0046):
a super admin assigns a plan (audited from -> to, with charging off), other console roles and
customers cannot, the scan engine runs only the modules the plan covers, schedules follow the
plan, the customer sees what the plan covers, and the provider path stays inert."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy import select, update

from guardhub_api.billing import entitlements, service
from guardhub_api.common.errors import UnprocessableError
from guardhub_api.db.models import AuditLog, BillingPlan, Module, Project, Subscription, User
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.scans.service import _within_plan

from .conftest import new_client, signed_in
from .test_active import make_admin

ADMIN = "/api/v1/admin"


async def _user_id(email: str) -> uuid.UUID:
    async with db_session(DbContext.system()) as session:
        return (await session.execute(select(User.id).where(User.email == email))).scalar_one()


async def _tiers(**tiers: str) -> None:
    async with db_session(DbContext.system()) as session:
        for key, plan in tiers.items():
            await session.execute(update(Module).where(Module.key == key).values(min_plan=plan))


async def _plan_of(user_id: uuid.UUID) -> str:
    async with db_session(DbContext.system()) as session:
        return (await entitlements.for_user(session, user_id)).plan


async def test_super_admin_assigns_a_plan_audited_and_the_engine_follows(client: httpx.AsyncClient) -> None:
    async with new_client("198.51.100.120") as customer:
        email, _ = await signed_in(customer)
        user_id = await _user_id(email)
        await _tiers(tls_cert="free", info_leak="starter", active_xss="free")

        async with db_session(DbContext.system()) as session:
            assert await _within_plan(session, user_id, ["tls_cert", "info_leak"], manual=False) == [
                "tls_cert"
            ]

        r = await customer.put(f"{ADMIN}/customers/{user_id}/plan", json={"plan": "pro", "reason": "self"})
        assert r.status_code == 404  # a customer never reaches it

        admin_email = await make_admin(client)
        admin_id = await _user_id(admin_email)
        r = await client.put(
            f"{ADMIN}/customers/{user_id}/plan", json={"plan": "internal_full", "reason": "founder test"}
        )
        assert r.status_code == 200, r.text
        assert r.json()["effective_plan"] == "internal_full"
        async with db_session(DbContext.system()) as session:
            row = (
                await session.execute(
                    select(AuditLog)
                    .where(AuditLog.target == str(user_id), AuditLog.action == "billing.plan_assigned")
                    .order_by(AuditLog.id.desc())
                )
            ).scalar()
            assert row is not None and row.actor == f"admin:{admin_id}"
            assert row.metadata_["from"] == "free" and row.metadata_["to"] == "internal_full"
            assert row.metadata_["source"] == "manual"
            # every module the plan covers, active ones included (their own gates still apply)
            assert await _within_plan(session, user_id, ["tls_cert", "info_leak"], manual=False) == [
                "tls_cert",
                "info_leak",
            ]
            assert (await entitlements.for_user(session, user_id)).covers("active_xss")

        body = (await customer.get("/api/v1/billing")).json()
        assert body["plan"] == "internal_full"
        assert body["coverage"] and all(m["included"] for m in body["coverage"])

        r = await client.put(f"{ADMIN}/customers/{user_id}/plan", json={"plan": "free", "reason": "back"})
        assert r.status_code == 200 and r.json()["effective_plan"] == "free"
        body = (await customer.get("/api/v1/billing")).json()
        coverage = {m["key"]: m for m in body["coverage"]}
        if "info_leak" in coverage:  # only switched-on modules are listed
            assert coverage["info_leak"]["included"] is False
        assert all(not m["included"] for m in body["coverage"] if m["active"])


async def test_only_a_super_admin_assigns(client: httpx.AsyncClient) -> None:
    async with new_client("198.51.100.121") as customer:
        email, _ = await signed_in(customer)
    user_id = await _user_id(email)
    admin_email = await make_admin(client)
    async with db_session(DbContext.system()) as session:
        await session.execute(
            update(User).where(User.email == admin_email).values(admin_role="finance")
        )  # billing.manage, but not plans.assign
    try:
        r = await client.put(f"{ADMIN}/customers/{user_id}/plan", json={"plan": "pro", "reason": "try"})
        assert r.status_code == 403 and r.json()["error"]["code"] == "permission_denied"
        r = await client.post(
            f"{ADMIN}/billing/subscriptions", json={"email": email, "plan": "pro", "reason": "try"}
        )
        assert r.status_code == 403 and r.json()["error"]["code"] == "permission_denied"
    finally:
        async with db_session(DbContext.system()) as session:
            await session.execute(
                update(User).where(User.email == admin_email).values(admin_role="super_admin")
            )
    assert await _plan_of(user_id) == "free"


async def test_schedules_follow_the_plan(client: httpx.AsyncClient) -> None:
    email, _ = await signed_in(client)
    user_id = await _user_id(email)
    r = await client.post("/api/v1/projects", json={"name": "S", "target_url": "sched-plan.example"})
    assert r.status_code == 201, r.text
    project_id = r.json()["id"]
    async with db_session(DbContext.system()) as session:
        await session.execute(
            update(BillingPlan).where(BillingPlan.key == "free").values(scan_frequencies=["weekly"])
        )  # as migration 0046 seeds it (the conftest relaxes it for other tests)
        await session.execute(
            update(Project)
            .where(Project.id == uuid.UUID(project_id))
            .values(ownership_verified_at=datetime.now(UTC))
        )
    r = await client.patch(f"/api/v1/projects/{project_id}", json={"scan_frequency": "daily"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "plan_frequency_not_included"
    r = await client.patch(f"/api/v1/projects/{project_id}", json={"scan_frequency": "weekly"})
    assert r.status_code == 200, r.text
    async with db_session(DbContext.system()) as session:
        await entitlements.set_plan(
            session, user_id=user_id, plan="starter", actor="system:test", source="manual", reason="test"
        )
    r = await client.patch(f"/api/v1/projects/{project_id}", json={"scan_frequency": "daily"})
    assert r.status_code == 200, r.text


async def test_the_provider_path_is_inert_while_charging_is_off(client: httpx.AsyncClient) -> None:
    email, _ = await signed_in(client)
    user_id = await _user_id(email)
    assert await service.apply_provider_plan(user_id, "pro", "iyzico") is False
    async with db_session(DbContext.system()) as session:
        assert (
            await session.execute(select(Subscription).where(Subscription.user_id == user_id))
        ).scalar() is None
        with pytest.raises(UnprocessableError):  # a provider never sets the internal plan
            await entitlements.set_plan(
                session,
                user_id=user_id,
                plan="internal_full",
                actor="system:billing:iyzico",
                source="provider",
                reason="x",
            )
