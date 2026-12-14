"""Removing a site (customer panel) against real PostgreSQL.

- The owner removes it for good: the site, its scans and reports, and its schedule are gone, and
  the plan's site slot is free again.
- Only the owner can remove it; another customer gets "not found" and nothing changes.
- Removal is refused while a scan of the site is queued or running.
- The last 24 hours of manual scans still count toward the daily limit, so removing and re-adding
  a site never resets it.
- Removal is audit-logged.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import func, select, update

from guardhub_api.billing import service as billing
from guardhub_api.db.models import AuditLog, Finding, Project, Scan, ScanUsageDebit
from guardhub_api.db.session import DbContext, db_session

from .conftest import new_client, signed_in


async def _verified_site(client: httpx.AsyncClient) -> tuple[str, str, uuid.UUID]:
    target = f"remove-{uuid.uuid4().hex[:6]}.example"
    r = await client.post("/api/v1/projects", json={"name": "To remove", "target_url": target})
    assert r.status_code == 201, r.text
    body = r.json()
    async with db_session(DbContext.system()) as session:
        await session.execute(
            update(Project).where(Project.id == uuid.UUID(body["id"]))
            .values(ownership_verified_at=datetime.now(UTC), ownership_method="well_known",
                    scan_frequency="daily", next_scan_at=datetime.now(UTC) + timedelta(hours=1))
        )  # fmt: skip
        owner = (await session.get(Project, uuid.UUID(body["id"]))).user_id  # type: ignore[union-attr]
    return body["id"], body["target_url"], owner


async def _scan(
    project_id: str, owner: uuid.UUID, target: str, *, trigger: str, status: str, age: timedelta
) -> uuid.UUID:
    async with db_session(DbContext.system()) as session:
        scan = Scan(
            project_id=uuid.UUID(project_id),
            user_id=owner,
            target_url=target,
            trigger=trigger,
            status=status,
            created_at=datetime.now(UTC) - age,
        )
        session.add(scan)
        await session.flush()
        if status == "done":
            session.add(
                Finding(
                    scan_id=scan.id,
                    check_id="tls_cert",
                    finding_key="http_not_redirected",
                    severity="medium",
                    title_key="t",
                    plain_summary="s",
                    fix_guidance="f",
                    fingerprint=uuid.uuid4().hex,
                )
            )
        return scan.id


async def test_owner_removes_site_for_good_and_daily_usage_is_kept(client: httpx.AsyncClient) -> None:
    await signed_in(client)
    project_id, target, owner = await _verified_site(client)
    await _scan(project_id, owner, target, trigger="manual", status="done", age=timedelta(hours=1))
    await _scan(project_id, owner, target, trigger="manual", status="failed", age=timedelta(hours=3))
    await _scan(project_id, owner, target, trigger="manual", status="done", age=timedelta(days=2))
    await _scan(project_id, owner, target, trigger="scheduled", status="done", age=timedelta(hours=2))
    running = await _scan(
        project_id, owner, target, trigger="manual", status="running", age=timedelta(minutes=1)
    )

    # a running scan blocks removal: nothing is left behind half-way
    r = await client.delete(f"/api/v1/projects/{project_id}")
    assert r.status_code == 409, r.text
    assert r.json()["error"]["code"] == "scan_in_progress"
    assert (await client.get(f"/api/v1/projects/{project_id}")).status_code == 200

    async with db_session(DbContext.system()) as session:
        await session.execute(update(Scan).where(Scan.id == running).values(status="done"))
    async with db_session(DbContext.system()) as session:
        usage_before = await billing.manual_scans_since(session, owner, datetime.now(UTC) - timedelta(days=1))
    assert usage_before == 3  # 1 h, 3 h, and the 1-minute one; the 2-day and scheduled ones don't count

    r = await client.delete(f"/api/v1/projects/{project_id}")
    assert r.status_code == 204, r.text

    # gone from the customer's view
    assert (await client.get(f"/api/v1/projects/{project_id}")).status_code == 404
    assert all(p["id"] != project_id for p in (await client.get("/api/v1/projects")).json())
    async with db_session(DbContext.system()) as session:
        pid = uuid.UUID(project_id)
        assert await session.get(Project, pid) is None
        assert (
            await session.execute(select(func.count()).select_from(Scan).where(Scan.project_id == pid))
        ).scalar_one() == 0
        assert (
            await session.execute(
                select(func.count())
                .select_from(Finding)
                .join(Scan, Scan.id == Finding.scan_id)
                .where(Scan.user_id == owner)
            )
        ).scalar_one() == 0
        # the daily limit still sees the same manual scans: only their times are kept
        debits = (
            (await session.execute(select(ScanUsageDebit).where(ScanUsageDebit.user_id == owner)))
            .scalars()
            .all()
        )
        assert len(debits) == 3
        usage_after = await billing.manual_scans_since(session, owner, datetime.now(UTC) - timedelta(days=1))
        assert usage_after == usage_before
        audit = (
            await session.execute(
                select(AuditLog).where(AuditLog.action == "project.delete", AuditLog.target == project_id)
            )
        ).scalar_one()
        assert audit.actor == f"user:{owner}"
        assert audit.metadata_["scans"] == "5" and audit.metadata_["usage_kept"] == "3"

    # the site slot is free: the same site can be added again
    r = await client.post("/api/v1/projects", json={"name": "Again", "target_url": target})
    assert r.status_code == 201, r.text


async def test_only_the_owner_can_remove_a_site(client: httpx.AsyncClient) -> None:
    await signed_in(client)
    project_id, target, owner = await _verified_site(client)
    await _scan(project_id, owner, target, trigger="manual", status="done", age=timedelta(hours=1))

    async with new_client("198.51.100.8") as other:
        await signed_in(other)
        r = await other.delete(f"/api/v1/projects/{project_id}")
        assert r.status_code == 404, r.text  # "not yours" looks like "missing"

    assert (await client.get(f"/api/v1/projects/{project_id}")).status_code == 200
    async with db_session(DbContext.system()) as session:
        pid = uuid.UUID(project_id)
        assert (
            await session.execute(select(func.count()).select_from(Scan).where(Scan.project_id == pid))
        ).scalar_one() == 1
        assert (
            await session.execute(
                select(func.count()).select_from(ScanUsageDebit).where(ScanUsageDebit.user_id == owner)
            )
        ).scalar_one() == 0
