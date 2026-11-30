"""Customer data export (docs/admin/tenants.md, migration 0032).

A JSON bundle of the customer's own account, projects, scans and findings, built by a background
job (api-jobs) and downloadable ONLY by that customer for 7 days:

- The bundle is read in the customer's own RLS context (role user, their id), so it can only
  contain their rows.
- It is stored in `customer_export_files`, whose RLS lets only the owning customer (user context)
  and the system context read it. An admin context cannot read it, so an admin who asks for an
  export FOR a customer only ever sees its status, size and times; the file reaches the
  customer's own account (Account → Security → Your data).
- Evidence bodies are not included (they are encrypted at rest and stay in the report view).
- A daily job deletes expired files and marks the export `expired`.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Response
from pydantic import BaseModel
from sqlalchemy import delete, func, select

from guardhub_api.auth.deps import FullSession
from guardhub_api.common import audit
from guardhub_api.common.errors import ConflictError, NotFoundError, UnprocessableError
from guardhub_api.db.models import CustomerExport, CustomerExportFile, Finding, Project, Scan, User
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.jobs import client as jobs

log = logging.getLogger("guardhub.exports")

TTL = timedelta(days=7)
FORMAT = "guardhub-export/1"
MAX_FINDINGS = 50_000
SELF_PER_DAY = 3
Status = Literal["pending", "ready", "failed", "expired"]


class ExportView(BaseModel):
    """Metadata only: never the content."""

    id: uuid.UUID
    status: Status
    requested_by: Literal["self", "admin"]
    created_at: datetime
    finished_at: datetime | None
    expires_at: datetime
    size_bytes: int | None
    error: str | None


def view(e: CustomerExport, now: datetime | None = None) -> ExportView:
    now = now or datetime.now(UTC)
    status: Status = e.status  # type: ignore[assignment]
    if status in ("pending", "ready") and e.expires_at <= now:
        status = "expired"
    return ExportView(
        id=e.id,
        status=status,
        requested_by=e.requested_by,
        created_at=e.created_at,
        finished_at=e.finished_at,
        expires_at=e.expires_at,
        size_bytes=e.size_bytes,
        error=e.error,
    )


async def request_export(user_id: uuid.UUID, *, by: Literal["self", "admin"], by_id: uuid.UUID) -> ExportView:
    """Record a pending export for `user_id` and queue the job that builds it. The caller has
    already authorised the request (the customer themselves, or an admin with tenants.manage)."""
    now = datetime.now(UTC)
    async with db_session(DbContext.system()) as session:
        busy = (
            await session.execute(
                select(CustomerExport.id).where(
                    CustomerExport.user_id == user_id,
                    CustomerExport.status == "pending",
                    CustomerExport.created_at > now - timedelta(hours=1),
                )
            )
        ).scalar()
        if busy is not None:
            raise ConflictError("export_pending", "An export is already being prepared.")
        if by == "self":
            today = int(
                (
                    await session.execute(
                        select(func.count())
                        .select_from(CustomerExport)
                        .where(
                            CustomerExport.user_id == user_id,
                            CustomerExport.created_at > now - timedelta(days=1),
                        )
                    )
                ).scalar_one()
            )
            if today >= SELF_PER_DAY:
                raise UnprocessableError("export_limit", "Try again tomorrow.", {"limit": str(SELF_PER_DAY)})
        row = CustomerExport(
            user_id=user_id,
            requested_by=by,
            requested_by_id=by_id,
            status="pending",
            created_at=now,
            expires_at=now + TTL,
        )
        session.add(row)
        await session.flush()
        export_id = row.id
    try:
        await jobs.enqueue_customer_export(export_id)
    except Exception:
        log.exception("export_enqueue_failed", extra={"export_id": str(export_id)})
        async with db_session(DbContext.system()) as session:
            failed = await session.get(CustomerExport, export_id, with_for_update=True)
            if failed is not None:
                failed.status, failed.error, failed.finished_at = "failed", "queue_unavailable", now
    async with db_session(DbContext.system()) as session:
        current = await session.get(CustomerExport, export_id)
        assert current is not None
        return view(current)


def _iso(v: datetime | None) -> str | None:
    return v.isoformat() if v else None


async def bundle(user_id: uuid.UUID) -> dict[str, object]:
    """The customer's own data, read in their own RLS context."""
    ctx = DbContext(role="user", user_id=user_id)
    async with db_session(ctx) as session:
        user = await session.get(User, user_id)
        if user is None:
            raise NotFoundError("user_not_found", "User not found.")
        projects = (
            (
                await session.execute(
                    select(Project).where(Project.user_id == user_id).order_by(Project.created_at)
                )
            )
            .scalars()
            .all()
        )
        scans = (
            (await session.execute(select(Scan).where(Scan.user_id == user_id).order_by(Scan.created_at)))
            .scalars()
            .all()
        )
        findings = (
            (
                await session.execute(
                    select(Finding)
                    .join(Scan, Scan.id == Finding.scan_id)
                    .where(Scan.user_id == user_id)
                    .order_by(Finding.created_at)
                    .limit(MAX_FINDINGS)
                )
            )
            .scalars()
            .all()
        )
        return {
            "format": FORMAT,
            "generated_at": datetime.now(UTC).isoformat(),
            "account": {
                "id": str(user.id),
                "email": user.email,
                "display_name": user.display_name,
                "locale": user.locale,
                "created_at": _iso(user.created_at),
            },
            "projects": [
                {
                    "id": str(p.id),
                    "name": p.name,
                    "kind": p.kind,
                    "target_url": p.target_url,
                    "repo_full_name": p.repo_full_name,
                    "ownership_verified_at": _iso(p.ownership_verified_at),
                    "ownership_method": p.ownership_method,
                    "scan_frequency": p.scan_frequency,
                    "created_at": _iso(p.created_at),
                }
                for p in projects
            ],
            "scans": [
                {
                    "id": str(s.id),
                    "project_id": str(s.project_id) if s.project_id else None,
                    "target_url": s.target_url,
                    "status": s.status,
                    "score": s.score,
                    "trigger": s.trigger,
                    "checks": list(s.checks or []),
                    "failed_checks": list(s.failed_checks or []),
                    "created_at": _iso(s.created_at),
                    "finished_at": _iso(s.finished_at),
                }
                for s in scans
            ],
            "findings": [
                {
                    "id": str(f.id),
                    "scan_id": str(f.scan_id),
                    "check_id": f.check_id,
                    "finding_key": f.finding_key,
                    "severity": f.severity,
                    "title_key": f.title_key,
                    "params": dict(f.params or {}),
                    "fingerprint": f.fingerprint,
                    "status": f.status,
                    "created_at": _iso(f.created_at),
                }
                for f in findings
            ],
            "findings_truncated": len(findings) >= MAX_FINDINGS,
        }


async def build(export_id: uuid.UUID) -> str:
    """The job: build the bundle and store it (system context). Returns the outcome."""
    async with db_session(DbContext.system()) as session:
        row = await session.get(CustomerExport, export_id)
        if row is None or row.status != "pending":
            return "skipped"
        user_id = row.user_id
    now = datetime.now(UTC)
    try:
        content = json.dumps(await bundle(user_id), ensure_ascii=False, separators=(",", ":"))
    except Exception:
        log.exception("export_build_failed", extra={"export_id": str(export_id)})
        async with db_session(DbContext.system()) as session:
            failed = await session.get(CustomerExport, export_id, with_for_update=True)
            if failed is not None and failed.status == "pending":
                failed.status, failed.error, failed.finished_at = "failed", "build_failed", now
        return "failed"
    async with db_session(DbContext.system()) as session:
        row = await session.get(CustomerExport, export_id, with_for_update=True)
        if row is None or row.status != "pending":
            return "skipped"
        session.add(CustomerExportFile(export_id=export_id, user_id=user_id, content=content))
        row.status, row.finished_at = "ready", now
        row.size_bytes = len(content.encode("utf-8"))
        await audit.record(
            session,
            actor="system:exports",
            action="tenant.export_ready",
            target=str(user_id),
            metadata={"export": str(export_id), "size": str(row.size_bytes)},
        )
    return "ready"


async def purge_expired(now: datetime | None = None) -> int:
    """Delete the files of expired exports and mark them expired (daily job)."""
    now = now or datetime.now(UTC)
    async with db_session(DbContext.system()) as session:
        rows = (
            (
                await session.execute(
                    select(CustomerExport)
                    .where(CustomerExport.status != "expired", CustomerExport.expires_at <= now)
                    .with_for_update()
                )
            )
            .scalars()
            .all()
        )
        ids = [r.id for r in rows]
        if ids:
            await session.execute(delete(CustomerExportFile).where(CustomerExportFile.export_id.in_(ids)))
        for r in rows:
            r.status = "expired"
        return len(ids)


async def list_for(ctx: DbContext, user_id: uuid.UUID, limit: int = 20) -> list[ExportView]:
    async with db_session(ctx) as session:
        rows = (
            (
                await session.execute(
                    select(CustomerExport)
                    .where(CustomerExport.user_id == user_id)
                    .order_by(CustomerExport.created_at.desc())
                    .limit(limit)
                )
            )
            .scalars()
            .all()
        )
    now = datetime.now(UTC)
    return [view(r, now) for r in rows]


# ---- the customer's own routes ----

router = APIRouter(prefix="/exports", tags=["account"])


def _own_ctx(claims_user: uuid.UUID, role: str) -> DbContext:
    return DbContext.for_user(claims_user, role)


@router.get("")
async def my_exports(claims: FullSession) -> list[ExportView]:
    return await list_for(_own_ctx(claims.user_id, claims.role), claims.user_id)


@router.post("", status_code=202)
async def request_my_export(claims: FullSession) -> ExportView:
    if claims.role == "admin":
        raise UnprocessableError("export_customers_only", "Exports are for customer accounts.")
    result = await request_export(claims.user_id, by="self", by_id=claims.user_id)
    async with db_session(DbContext.system()) as session:
        await audit.record(
            session,
            actor=f"user:{claims.user_id}",
            action="tenant.export_requested",
            target=str(claims.user_id),
            metadata={"export": str(result.id), "by": "self"},
        )
    return result


@router.get("/{export_id}/download")
async def download(export_id: uuid.UUID, claims: FullSession) -> Response:
    """Only the customer it belongs to: the file's RLS hides it from every other context."""
    now = datetime.now(UTC)
    async with db_session(_own_ctx(claims.user_id, claims.role)) as session:
        meta = await session.get(CustomerExport, export_id)
        file = await session.get(CustomerExportFile, export_id)
    if meta is None or file is None or meta.user_id != claims.user_id or file.user_id != claims.user_id:
        raise NotFoundError("export_not_found", "This export does not exist or has expired.")
    if meta.status != "ready" or meta.expires_at <= now:
        raise NotFoundError("export_not_found", "This export does not exist or has expired.")
    async with db_session(DbContext.system()) as session:
        await audit.record(
            session,
            actor=f"user:{claims.user_id}",
            action="tenant.export_downloaded",
            target=str(claims.user_id),
            metadata={"export": str(export_id)},
        )
    stamp = meta.created_at.strftime("%Y%m%d")
    return Response(
        content=file.content,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="guardhub-export-{stamp}.json"',
            "Cache-Control": "no-store",
        },
    )
