"""Support access (docs/admin/support-access.md, migration 0033): time-limited, reasoned,
approved, audited, read-only access by one support admin to one customer's scan content.

- Requesting it (`support.request`) is the critical action `support.access`
  (admin/approvals.py): a reason (10-500 characters), a duration (15-240 minutes) and the
  requester's own current authenticator code. A second admin holding `support.approve` approves
  it. When the requester is the only eligible approver AND holds `support.approve`, it is
  approved at once and recorded as `sole_approver`; a requester who cannot approve, with nobody
  else to do it, is refused (`409 no_approver_available`).
- The grant row (`support_grants`) is written only in the system context. On execution it gets
  approved_at / starts_at / expires_at.
- The customer view opens `db_session(DbContext.support(admin, grant))`. The database itself shows
  only the grant's customer's projects, scans, findings and evidence, only while the grant is
  approved, unexpired and unrevoked, only to the admin who requested it, and refuses every write.
  The checks here are a second, friendlier layer on top.
- Every read is audited (`support.viewed`, with the grant and what was viewed) and so is the
  lifecycle (`support.requested`, `support.approved`, `support.revoked`, `support.expired`). Audit
  rows target the customer's id, so they also show on the customer's Activity tab.
- The customer sees every grant on their account (Account → Security and an in-app banner while
  one is active): when, the reason, the duration and the status, attributed to "GuardHub
  support", never to a named admin.

Support access never impersonates the customer's session, never starts a scan and never changes
customer data.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from guardhub_api.admin import approvals
from guardhub_api.auth import rbac
from guardhub_api.auth.deps import FullSession
from guardhub_api.auth.security import SessionClaims
from guardhub_api.common import audit
from guardhub_api.common.errors import ConflictError, ForbiddenError, NotFoundError, UnprocessableError
from guardhub_api.common.redis import get_redis
from guardhub_api.db.models import AdminApproval, Project, Scan, SupportGrant, User
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.scans import repository as scan_repository
from guardhub_api.scans import service as scan_service
from guardhub_api.scans.schemas import ScanSummary, ScanView

router = APIRouter(prefix="/admin", tags=["admin"])
customer_router = APIRouter(prefix="/account/support-access", tags=["account"])

ACTION = "support.access"
MIN_MINUTES, MAX_MINUTES = 15, 240
REASON_MIN, REASON_MAX = 10, 500
GrantStatus = Literal["pending", "active", "expired", "revoked", "rejected", "failed"]
_ORDER: dict[str, int] = {"active": 0, "pending": 1}
Locale = Annotated[str, Query(pattern=r"^[A-Za-z-]{2,8}$")]


def _admin_ctx(claims: SessionClaims) -> DbContext:
    return DbContext(role="admin", user_id=claims.user_id)


def _actor(user_id: uuid.UUID | None) -> str:
    return f"admin:{user_id}" if user_id else "system:support"


def _clean_reason(reason: str) -> str:
    reason = (reason or "").strip()
    if not REASON_MIN <= len(reason) <= REASON_MAX:
        raise UnprocessableError(
            "support_reason_invalid", f"Give a reason of {REASON_MIN} to {REASON_MAX} characters."
        )
    return reason


def _check_minutes(minutes: int) -> int:
    if not MIN_MINUTES <= minutes <= MAX_MINUTES:
        raise UnprocessableError(
            "support_duration_invalid", f"The duration must be {MIN_MINUTES} to {MAX_MINUTES} minutes."
        )
    return minutes


def grant_status(grant: SupportGrant, approval_status: str | None, now: datetime) -> GrantStatus:
    if grant.revoked_at is not None:
        return "revoked"
    if grant.approved_at is not None and grant.starts_at is not None and grant.expires_at is not None:
        return "active" if grant.starts_at <= now < grant.expires_at else "expired"
    if approval_status == "pending":
        return "pending"
    if approval_status == "rejected":
        return "rejected"
    if approval_status == "expired":
        return "expired"
    return "failed"  # approved, but the grant could not be activated (see the audit log)


# ---- views ----


class GrantView(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    tenant_email: str | None
    requested_by: uuid.UUID | None
    requested_by_email: str | None
    reason: str
    scope: str
    duration_minutes: int
    approval_id: uuid.UUID | None
    approval_status: str | None
    approved_by: uuid.UUID | None
    approved_by_email: str | None
    approved_at: datetime | None
    starts_at: datetime | None
    expires_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime
    status: GrantStatus
    seconds_left: int
    mine: bool  # requested by the caller: only then can the customer view be opened


class PendingSupportAccess(BaseModel):
    pending: Literal[True] = True
    approval: approvals.ApprovalView
    grant: GrantView


class GrantActivated(BaseModel):
    """What the approval executor returns (also the answer of POST /admin/approvals)."""

    grant_id: uuid.UUID
    tenant_id: uuid.UUID
    expires_at: datetime


async def _views(
    session: AsyncSession,
    caller: uuid.UUID,
    *,
    tenant: uuid.UUID | None = None,
    grant: uuid.UUID | None = None,
) -> list[GrantView]:
    tenant_user, requester, approver = aliased(User), aliased(User), aliased(User)
    stmt = (
        select(SupportGrant, AdminApproval.status, tenant_user.email, requester.email, approver.email)
        .outerjoin(AdminApproval, AdminApproval.id == SupportGrant.approval_id)
        .outerjoin(tenant_user, tenant_user.id == SupportGrant.tenant_id)
        .outerjoin(requester, requester.id == SupportGrant.requested_by)
        .outerjoin(approver, approver.id == SupportGrant.approved_by)
    )
    if tenant is not None:
        stmt = stmt.where(SupportGrant.tenant_id == tenant)
    if grant is not None:
        stmt = stmt.where(SupportGrant.id == grant)
    rows = (await session.execute(stmt.order_by(SupportGrant.created_at.desc()).limit(200))).all()
    now = datetime.now(UTC)
    out = []
    for g, approval_status, tenant_email, requester_email, approver_email in rows:
        status = grant_status(g, approval_status, now)
        left = int((g.expires_at - now).total_seconds()) if status == "active" and g.expires_at else 0
        out.append(
            GrantView(
                id=g.id,
                tenant_id=g.tenant_id,
                tenant_email=tenant_email,
                requested_by=g.requested_by,
                requested_by_email=requester_email,
                reason=g.reason,
                scope=g.scope,
                duration_minutes=g.duration_minutes,
                approval_id=g.approval_id,
                approval_status=approval_status,
                approved_by=g.approved_by,
                approved_by_email=approver_email,
                approved_at=g.approved_at,
                starts_at=g.starts_at,
                expires_at=g.expires_at,
                revoked_at=g.revoked_at,
                created_at=g.created_at,
                status=status,
                seconds_left=max(left, 0),
                mine=g.requested_by == caller,
            )
        )
    out.sort(key=lambda v: _ORDER.get(v.status, 2))  # stable: newest first within each group
    return out


async def _one(claims: SessionClaims, grant_id: uuid.UUID) -> GrantView:
    async with db_session(_admin_ctx(claims)) as session:
        found = await _views(session, claims.user_id, grant=grant_id)
    if not found:
        raise NotFoundError("support_grant_not_found", "This support access does not exist.")
    return found[0]


# ---- lifecycle ----


async def record_expiries() -> int:
    """Audit `support.expired` once for every approved grant whose time ran out (cron + lists).
    The database stops honouring a grant at expires_at whether or not this has run."""
    now = datetime.now(UTC)
    async with db_session(DbContext.system()) as session:
        ended = (
            (
                await session.execute(
                    select(SupportGrant)
                    .where(
                        SupportGrant.approved_at.is_not(None),
                        SupportGrant.revoked_at.is_(None),
                        SupportGrant.expiry_recorded_at.is_(None),
                        SupportGrant.expires_at <= now,
                    )
                    .with_for_update(skip_locked=True)
                )
            )
            .scalars()
            .all()
        )
        for g in ended:
            g.expiry_recorded_at = now
            await audit.record(
                session,
                actor="system:support",
                action="support.expired",
                target=str(g.tenant_id),
                metadata={"grant": str(g.id), "expired_at": g.expires_at.isoformat() if g.expires_at else ""},
            )
    return len(ended)


async def _customer_exists(session: AsyncSession, user_id: uuid.UUID) -> User:
    user = await session.get(User, user_id)
    if user is None or user.role != "user":
        raise NotFoundError("customer_not_found", "Customer not found.")
    return user


@approvals.executor(ACTION)
async def _approved_support_access(e: approvals.Execution) -> GrantActivated:
    """Activate the grant of an approved `support.access`: approved_at = starts_at = now,
    expires_at = now + its duration. Refuses a grant that was revoked meanwhile."""
    try:
        tenant_id = uuid.UUID(e.target)
    except ValueError as exc:
        raise UnprocessableError("approval_target_invalid", "The target must be an account id.") from exc
    now = datetime.now(UTC)
    async with db_session(DbContext.system()) as session:
        grant = (
            await session.execute(
                select(SupportGrant).where(SupportGrant.approval_id == e.approval_id).with_for_update()
            )
        ).scalar_one_or_none()
        if grant is None:  # requested through POST /admin/approvals: build it from the approval
            try:
                minutes = int(e.payload.get("duration_minutes", "0"))
            except ValueError:
                minutes = 0
            grant = SupportGrant(
                tenant_id=tenant_id,
                requested_by=e.requested_by,
                reason=_clean_reason(e.reason),
                scope="read",
                duration_minutes=_check_minutes(minutes),
                approval_id=e.approval_id,
                created_at=now,
            )
            await _customer_exists(session, tenant_id)
            session.add(grant)
            await session.flush()
            await audit.record(
                session,
                actor=_actor(e.requested_by),
                action="support.requested",
                target=str(tenant_id),
                metadata={"grant": str(grant.id), "approval": str(e.approval_id), "minutes": str(minutes)},
            )
        if grant.tenant_id != tenant_id:
            raise ConflictError("support_grant_mismatch", "The approval does not match this support access.")
        if grant.revoked_at is not None:
            raise ConflictError("support_grant_revoked", "This support access was revoked.")
        if grant.approved_at is None:
            await _customer_exists(session, tenant_id)
            grant.approved_by = e.approved_by
            grant.approved_at = grant.starts_at = now
            grant.expires_at = now + timedelta(minutes=grant.duration_minutes)
            await audit.record(
                session,
                actor=f"admin:{e.approved_by}",
                action="support.approved",
                target=str(tenant_id),
                metadata={
                    "grant": str(grant.id),
                    "until": grant.expires_at.isoformat(),
                    "minutes": str(grant.duration_minutes),
                    **e.audit_meta(),
                },
            )
        until = grant.expires_at or now
        return GrantActivated(grant_id=grant.id, tenant_id=tenant_id, expires_at=until)


# ---- admin routes: request, list, revoke ----


class SupportAccessRequest(BaseModel):
    reason: str = Field(max_length=REASON_MAX + 50)
    duration_minutes: int = Field(ge=MIN_MINUTES, le=MAX_MINUTES)
    code: approvals.Code = None


@router.post("/customers/{user_id}/support-access", response_model=None)
async def request_support_access(
    user_id: uuid.UUID, body: SupportAccessRequest, claims: rbac.SupportRequest
) -> GrantView | JSONResponse:
    """Request read-only access to this customer's scan content (a critical action)."""
    reason = _clean_reason(body.reason)
    minutes = _check_minutes(body.duration_minutes)
    now = datetime.now(UTC)
    async with db_session(_admin_ctx(claims)) as session:
        await _customer_exists(session, user_id)
        live = (
            await session.execute(
                select(SupportGrant.id).where(
                    SupportGrant.tenant_id == user_id,
                    SupportGrant.requested_by == claims.user_id,
                    SupportGrant.revoked_at.is_(None),
                    SupportGrant.approved_at.is_not(None),
                    SupportGrant.expires_at > now,
                )
            )
        ).scalar()
        if live is not None:
            raise ConflictError("support_grant_active", "You already have active support access here.")
    decision = await approvals.require_approval(
        claims,
        action=ACTION,
        target=str(user_id),
        reason=reason,
        code=body.code,
        payload={"duration_minutes": str(minutes)},
    )
    async with db_session(DbContext.system()) as session:
        grant_id = (
            await session.execute(
                insert(SupportGrant)
                .values(
                    tenant_id=user_id,
                    requested_by=claims.user_id,
                    reason=reason,
                    scope="read",
                    duration_minutes=minutes,
                    approval_id=decision.approval.id,
                )
                .on_conflict_do_nothing(index_elements=["approval_id"])
                .returning(SupportGrant.id)
            )
        ).scalar()
        if grant_id is None:
            grant_id = (
                await session.execute(
                    select(SupportGrant.id).where(SupportGrant.approval_id == decision.approval.id)
                )
            ).scalar_one()
        else:
            await audit.record(
                session,
                actor=f"admin:{claims.user_id}",
                action="support.requested",
                target=str(user_id),
                metadata={
                    "grant": str(grant_id),
                    "approval": str(decision.approval.id),
                    "minutes": str(minutes),
                    "reason": reason[:200],
                    "pending": str(decision.execution is None).lower(),
                },
            )
    if decision.execution is None:
        pending = PendingSupportAccess(approval=decision.approval, grant=await _one(claims, grant_id))
        return JSONResponse(status_code=202, content=pending.model_dump(mode="json"))
    await approvals.execute(decision.execution)
    return await _one(claims, grant_id)


@router.get("/customers/{user_id}/support-access")
async def customer_grants(user_id: uuid.UUID, claims: rbac.TenantsView) -> list[GrantView]:
    await record_expiries()
    async with db_session(_admin_ctx(claims)) as session:
        await _customer_exists(session, user_id)
        return await _views(session, claims.user_id, tenant=user_id)


@router.get("/support/grants")
async def all_grants(
    claims: rbac.TenantsView, status: Annotated[GrantStatus | None, Query()] = None
) -> list[GrantView]:
    """Every support access, active first (then pending, then the rest, newest first)."""
    await record_expiries()
    async with db_session(_admin_ctx(claims)) as session:
        views = await _views(session, claims.user_id)
    return [v for v in views if status is None or v.status == status]


@router.post("/support/grants/{grant_id}/revoke")
async def revoke_grant(grant_id: uuid.UUID, claims: rbac.TenantsView) -> GrantView:
    """End a support access now (or withdraw a pending request): its requester, or anyone who
    holds support.approve."""
    role = await rbac.console_role(claims.user_id)
    now = datetime.now(UTC)
    actor = f"admin:{claims.user_id}"
    async with db_session(DbContext.system()) as session:
        grant = await session.get(SupportGrant, grant_id, with_for_update=True)
        if grant is None:
            raise NotFoundError("support_grant_not_found", "This support access does not exist.")
        own = grant.requested_by == claims.user_id and rbac.allowed(role, "support.request")
        if not (own or rbac.allowed(role, "support.approve")):
            raise ForbiddenError("permission_denied", "Your console role does not allow this.")
        if grant.revoked_at is not None:
            raise ConflictError("support_grant_revoked", "This support access was already revoked.")
        if grant.expires_at is not None and grant.expires_at <= now:
            raise ConflictError("support_grant_ended", "This support access has already ended.")
        grant.revoked_at, grant.revoked_by = now, claims.user_id
        was = "active" if grant.approved_at is not None else "pending"
        if grant.approval_id is not None:
            approval = await session.get(AdminApproval, grant.approval_id, with_for_update=True)
            if approval is not None and approval.status == "pending":
                approval.status, approval.decided_by, approval.decided_at = "rejected", claims.user_id, now
                await audit.record(
                    session,
                    actor=actor,
                    action="approval.rejected",
                    target=str(approval.id),
                    metadata={"action": ACTION, "subject": str(grant.tenant_id), "via": "support.revoke"},
                )
        await audit.record(
            session,
            actor=actor,
            action="support.revoked",
            target=str(grant.tenant_id),
            metadata={
                "grant": str(grant.id),
                "was": was,
                "own": str(grant.requested_by == claims.user_id).lower(),
            },
        )
    return await _one(claims, grant_id)


# ---- the read-only customer view (support context) ----


class SupportProject(BaseModel):
    id: uuid.UUID
    name: str
    kind: str
    target_url: str
    verified: bool
    scan_frequency: str
    created_at: datetime
    last_scan: ScanSummary | None


async def _usable(claims: SessionClaims, grant_id: uuid.UUID) -> SupportGrant:
    """The caller's own active grant (the database enforces the same rules again)."""
    async with db_session(_admin_ctx(claims)) as session:
        grant = await session.get(SupportGrant, grant_id)
    if grant is None:
        raise NotFoundError("support_grant_not_found", "This support access does not exist.")
    if grant.requested_by != claims.user_id:
        raise ForbiddenError("support_grant_not_yours", "Only the admin who requested it can use it.")
    if grant_status(grant, None, datetime.now(UTC)) != "active":
        raise ForbiddenError("support_grant_inactive", "This support access is not active.")
    return grant


async def _viewed(
    session: AsyncSession, claims: SessionClaims, grant: SupportGrant, view: str, **meta: str
) -> None:
    await audit.record(
        session,
        actor=f"admin:{claims.user_id}",
        action="support.viewed",
        target=str(grant.tenant_id),
        metadata={"grant": str(grant.id), "view": view, **meta},
    )


@router.get("/support/grants/{grant_id}/projects")
async def support_projects(grant_id: uuid.UUID, claims: rbac.SupportRequest) -> list[SupportProject]:
    grant = await _usable(claims, grant_id)
    async with db_session(DbContext.support(claims.user_id, grant.id)) as session:
        projects = list(
            (
                await session.execute(
                    select(Project).where(Project.user_id == grant.tenant_id).order_by(Project.created_at)
                )
            )
            .scalars()
            .all()
        )
        latest = await scan_repository.latest_for_projects(session, [p.id for p in projects])
        summaries = {s.project_id: s for s in await scan_service.summaries(session, list(latest.values()))}
        await _viewed(session, claims, grant, "projects", count=str(len(projects)))
    return [
        SupportProject(
            id=p.id,
            name=p.name,
            kind=p.kind,
            target_url=p.target_url,
            verified=p.ownership_verified_at is not None,
            scan_frequency=p.scan_frequency,
            created_at=p.created_at,
            last_scan=summaries.get(p.id),
        )
        for p in projects
    ]


@router.get("/support/grants/{grant_id}/projects/{project_id}/scans")
async def support_scans(
    grant_id: uuid.UUID, project_id: uuid.UUID, claims: rbac.SupportRequest
) -> list[ScanSummary]:
    grant = await _usable(claims, grant_id)
    async with db_session(DbContext.support(claims.user_id, grant.id)) as session:
        project = await session.get(Project, project_id)
        if project is None or project.user_id != grant.tenant_id:
            raise NotFoundError("project_not_found", "Project not found.")
        scans = await scan_repository.list_for_project(session, project_id, limit=50)
        out = await scan_service.summaries(session, scans)
        await _viewed(session, claims, grant, "scans", project=str(project_id), count=str(len(out)))
    return out


@router.get("/support/grants/{grant_id}/scans/{scan_id}")
async def support_scan(
    grant_id: uuid.UUID, scan_id: uuid.UUID, claims: rbac.SupportRequest, locale: Locale = "en"
) -> ScanView:
    """One scan as the customer sees it: findings with their (redacted) evidence."""
    grant = await _usable(claims, grant_id)
    async with db_session(DbContext.support(claims.user_id, grant.id)) as session:
        scan = await session.get(Scan, scan_id)
        if scan is None or scan.user_id != grant.tenant_id:
            raise NotFoundError("scan_not_found", "Scan not found.")
        view = await scan_service.build_view(session, get_redis(), scan, locale)
        await _viewed(session, claims, grant, "scan", scan=str(scan_id), findings=str(len(view.findings)))
    return view


# ---- the customer's own view ----


class CustomerGrantView(BaseModel):
    """What a customer sees about support access to their account: never who, only "support"."""

    id: uuid.UUID
    by: Literal["support"] = "support"
    reason: str
    scope: str
    duration_minutes: int
    requested_at: datetime
    starts_at: datetime | None
    expires_at: datetime | None
    revoked_at: datetime | None
    status: GrantStatus


@customer_router.get("")
async def my_support_access(claims: FullSession) -> list[CustomerGrantView]:
    if claims.role == "admin":
        return []
    async with db_session(DbContext.system()) as session:
        rows = (
            await session.execute(
                select(SupportGrant, AdminApproval.status)
                .outerjoin(AdminApproval, AdminApproval.id == SupportGrant.approval_id)
                .where(SupportGrant.tenant_id == claims.user_id)
                .order_by(SupportGrant.created_at.desc())
                .limit(100)
            )
        ).all()
    now = datetime.now(UTC)
    views = [
        CustomerGrantView(
            id=g.id,
            reason=g.reason,
            scope=g.scope,
            duration_minutes=g.duration_minutes,
            requested_at=g.created_at,
            starts_at=g.starts_at,
            expires_at=g.expires_at,
            revoked_at=g.revoked_at,
            status=grant_status(g, approval_status, now),
        )
        for g, approval_status in rows
    ]
    views.sort(key=lambda v: _ORDER.get(v.status, 2))
    return views
