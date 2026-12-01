"""Approvals for critical console actions (docs/admin/rbac.md): step-up MFA + the two-person rule.

A critical action (auth/rbac.CRITICAL) is never run on a session cookie alone:

1. The requester holds the action's permission, gives a reason and a current authenticator code
   (auth/stepup.py: replay-protected, rate-limited).
2. If another active admin with two-factor who holds the same permission exists (never the
   requester, never the account the action is about), the request waits as `pending` (202 with
   the approval) for that person. The requester may not approve it; they may withdraw it.
3. If the requester is the only eligible approver (today's single-admin case), the request is
   approved by them at once, with that fresh code, and recorded with `sole_approver: true`.
4. An approval expires after 24 hours. Approving or rejecting also needs a current code.
5. Once approved, the action runs through its registered executor, which re-checks every rule
   of the action itself (the state may have changed while it waited).

Every transition is written to the append-only audit log (approval.requested / approved /
rejected / expired / executed / execution_failed) as well as to `admin_approvals` (migration
0031, admin/system only by RLS).
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from guardhub_api.auth import rbac, stepup
from guardhub_api.auth.security import SessionClaims
from guardhub_api.common import audit
from guardhub_api.common.errors import (
    ConflictError,
    ForbiddenError,
    GuardHubError,
    NotFoundError,
    UnprocessableError,
)
from guardhub_api.db.models import AdminApproval, User
from guardhub_api.db.session import DbContext, db_session

TTL = timedelta(hours=24)
Status = Literal["pending", "approved", "rejected", "expired", "executed"]


def _ctx(claims: SessionClaims) -> DbContext:
    return DbContext(role="admin", user_id=claims.user_id)


# ---- executors ----


@dataclass(frozen=True, slots=True)
class Execution:
    """An approved critical action, handed to its executor."""

    approval_id: uuid.UUID
    action: str
    target: str
    reason: str
    requested_by: uuid.UUID
    approved_by: uuid.UUID
    sole_approver: bool
    payload: dict[str, str] = field(default_factory=dict)

    @property
    def actor(self) -> str:
        return f"admin:{self.requested_by}"

    @property
    def ctx(self) -> DbContext:
        return DbContext(role="admin", user_id=self.approved_by)

    def audit_meta(self) -> dict[str, str]:
        return {
            "reason": self.reason[:200],
            "approval": str(self.approval_id),
            "approved_by": str(self.approved_by),
            "sole_approver": str(self.sole_approver).lower(),
        }


Executor = Callable[[Execution], Awaitable[BaseModel]]
_EXECUTORS: dict[str, Executor] = {}


def executor(action: str) -> Callable[[Executor], Executor]:
    """Register the function that performs an approved critical action."""
    if action not in rbac.CRITICAL or not rbac.CRITICAL[action].wired:
        raise ValueError(f"{action!r} is not a wired critical action")

    def register(fn: Executor) -> Executor:
        _EXECUTORS[action] = fn
        return fn

    return register


def registered() -> frozenset[str]:
    return frozenset(_EXECUTORS)


# ---- views ----


class ApprovalView(BaseModel):
    id: uuid.UUID
    action: str
    target: str
    payload: dict[str, str]
    reason: str
    requested_by: uuid.UUID | None
    requested_by_email: str | None = None
    requested_at: datetime
    status: Status
    decided_by: uuid.UUID | None
    decided_at: datetime | None
    expires_at: datetime


class PendingApproval(BaseModel):
    """The 202 answer of a critical action that now waits for a second admin."""

    pending: Literal[True] = True
    approval: ApprovalView


def _view(a: AdminApproval, email: str | None = None) -> ApprovalView:
    return ApprovalView(
        id=a.id,
        action=a.action,
        target=a.target,
        payload=dict(a.payload or {}),
        reason=a.reason,
        requested_by=a.requested_by,
        requested_by_email=email,
        requested_at=a.requested_at,
        status=a.status,
        decided_by=a.decided_by,
        decided_at=a.decided_at,
        expires_at=a.expires_at,
    )


# ---- the rules ----


def _spec(action: str) -> rbac.CriticalAction:
    spec = rbac.CRITICAL.get(action)
    if spec is None or not spec.wired or action not in _EXECUTORS:
        raise UnprocessableError("action_not_available", "This action cannot be requested.")
    return spec


def _subject(spec: rbac.CriticalAction, target: str) -> uuid.UUID | None:
    if not spec.subject_is_user:
        return None
    try:
        return uuid.UUID(target)
    except ValueError as exc:
        raise UnprocessableError("approval_target_invalid", "The target must be an account id.") from exc


async def other_approvers(
    session: AsyncSession, spec: rbac.CriticalAction, *, requester: uuid.UUID, subject: uuid.UUID | None
) -> int:
    """Active admins with two-factor who hold the action's permission, other than the requester
    and the account the action is about."""
    stmt = (
        select(func.count())
        .select_from(User)
        .where(
            User.role == "admin",
            User.disabled_at.is_(None),
            User.totp_enabled.is_(True),
            User.admin_role.in_(rbac.roles_with(spec.permission)),
            User.id != requester,
        )
    )
    if subject is not None:
        stmt = stmt.where(User.id != subject)
    return int((await session.execute(stmt)).scalar_one())


async def _expire_stale(session: AsyncSession, now: datetime) -> None:
    stale = (
        (
            await session.execute(
                select(AdminApproval)
                .where(AdminApproval.status == "pending", AdminApproval.expires_at <= now)
                .with_for_update()
            )
        )
        .scalars()
        .all()
    )
    for a in stale:
        a.status, a.decided_at = "expired", now
        await audit.record(
            session,
            actor="system:approvals",
            action="approval.expired",
            target=str(a.id),
            metadata={"action": a.action, "subject": a.target},
        )


@dataclass(frozen=True, slots=True)
class Decision:
    approval: ApprovalView
    execution: Execution | None  # None: pending, waiting for a second admin


async def require_approval(
    claims: SessionClaims,
    *,
    action: str,
    target: str,
    reason: str,
    code: str | None,
    payload: dict[str, str] | None = None,
) -> Decision:
    """Step-up MFA, then either approve at once (the requester is the only eligible approver) or
    record a pending approval for a second admin. Never runs the action itself (see `run`)."""
    spec = _spec(action)
    reason = (reason or "").strip()
    if len(reason) < 3:
        raise UnprocessableError("reason_required", "Give a reason (at least 3 characters).")
    subject = _subject(spec, target)
    await rbac.check(claims, spec.request_permission)
    # Only someone who may approve the action can be its sole approver (support access is
    # requested with support.request and approved with support.approve).
    can_approve = rbac.allowed(await rbac.console_role(claims.user_id), spec.permission)
    await stepup.verify(claims, code, via=action)
    now = datetime.now(UTC)
    async with db_session(_ctx(claims)) as session:
        await _expire_stale(session, now)
        duplicate = (
            await session.execute(
                select(AdminApproval.id).where(
                    AdminApproval.status == "pending",
                    AdminApproval.action == action,
                    AdminApproval.target == target,
                )
            )
        ).scalar()
        if duplicate is not None:
            raise ConflictError("approval_pending", "The same request is already waiting for approval.")
        others = await other_approvers(session, spec, requester=claims.user_id, subject=subject)
        if others == 0 and not can_approve:
            raise ConflictError("no_approver_available", "No other admin can approve this request.")
        sole = others == 0
        row = AdminApproval(
            action=action,
            target=target,
            payload=dict(payload or {}),
            reason=reason[:200],
            requested_by=claims.user_id,
            requested_at=now,
            expires_at=now + TTL,
            status="approved" if sole else "pending",
            decided_by=claims.user_id if sole else None,
            decided_at=now if sole else None,
        )
        session.add(row)
        await session.flush()
        actor = f"admin:{claims.user_id}"
        await audit.record(
            session,
            actor=actor,
            action="approval.requested",
            target=str(row.id),
            metadata={"action": action, "subject": target, "reason": row.reason, "approvers": str(others)},
        )
        if sole:
            await audit.record(
                session,
                actor=actor,
                action="approval.approved",
                target=str(row.id),
                metadata={"action": action, "subject": target, "sole_approver": "true", "self": "true"},
            )
        view = _view(row)
    execution = (
        Execution(
            approval_id=row.id,
            action=action,
            target=target,
            reason=row.reason,
            requested_by=claims.user_id,
            approved_by=claims.user_id,
            sole_approver=True,
            payload=dict(row.payload),
        )
        if sole
        else None
    )
    return Decision(approval=view, execution=execution)


async def execute(execution: Execution) -> BaseModel:
    """Run an approved action through its executor and record the outcome."""
    fn = _EXECUTORS[execution.action]
    meta = {"action": execution.action, "subject": execution.target}
    try:
        result = await fn(execution)
    except GuardHubError as exc:
        async with db_session(execution.ctx) as session:
            await audit.record(
                session,
                actor=f"admin:{execution.approved_by}",
                action="approval.execution_failed",
                target=str(execution.approval_id),
                metadata={**meta, "code": exc.code},
            )
        raise
    async with db_session(execution.ctx) as session:
        row = await session.get(AdminApproval, execution.approval_id, with_for_update=True)
        if row is not None and row.status == "approved":
            row.status = "executed"
        await audit.record(
            session,
            actor=f"admin:{execution.approved_by}",
            action="approval.executed",
            target=str(execution.approval_id),
            metadata=meta,
        )
    return result


def pending_response(approval: ApprovalView) -> JSONResponse:
    return JSONResponse(status_code=202, content=PendingApproval(approval=approval).model_dump(mode="json"))


async def run(
    claims: SessionClaims,
    *,
    action: str,
    target: str,
    reason: str,
    code: str | None,
    payload: dict[str, str] | None = None,
) -> BaseModel | JSONResponse:
    """What a route calls for a critical action: the action's result now (sole approver), or 202
    with the pending approval."""
    decision = await require_approval(
        claims, action=action, target=target, reason=reason, code=code, payload=payload
    )
    if decision.execution is None:
        return pending_response(decision.approval)
    return await execute(decision.execution)


async def decide(
    claims: SessionClaims, approval_id: uuid.UUID, *, approve: bool, code: str | None
) -> ApprovalView:
    async with db_session(_ctx(claims)) as session:
        row = await session.get(AdminApproval, approval_id)
        if row is None:
            raise NotFoundError("approval_not_found", "This approval does not exist.")
        spec = rbac.CRITICAL.get(row.action)
    if spec is None or row.action not in _EXECUTORS:
        raise UnprocessableError("action_not_available", "This action cannot be requested.")
    await rbac.check(claims, spec.permission)
    await stepup.verify(claims, code, via="approval.approve" if approve else "approval.reject")
    now = datetime.now(UTC)
    expired = False
    execution: Execution | None = None
    actor = f"admin:{claims.user_id}"
    async with db_session(_ctx(claims)) as session:
        row = await session.get(AdminApproval, approval_id, with_for_update=True)
        if row is None:
            raise NotFoundError("approval_not_found", "This approval does not exist.")
        if row.status != "pending":
            raise ConflictError("approval_not_pending", "This approval was already decided.")
        meta = {"action": row.action, "subject": row.target}
        if row.expires_at <= now:
            await _expire_stale(session, now)
            expired = True
        elif approve:
            subject = _subject(spec, row.target)
            if subject == claims.user_id:
                raise ForbiddenError("subject_cannot_approve", "You cannot approve an action about yourself.")
            sole = False
            if row.requested_by == claims.user_id:
                if await other_approvers(session, spec, requester=claims.user_id, subject=subject):
                    raise ForbiddenError(
                        "self_approval_forbidden", "Another admin must approve your own request."
                    )
                sole = True
            row.status, row.decided_by, row.decided_at = "approved", claims.user_id, now
            await audit.record(
                session,
                actor=actor,
                action="approval.approved",
                target=str(row.id),
                metadata={
                    **meta,
                    "sole_approver": str(sole).lower(),
                    "self": str(row.requested_by == claims.user_id).lower(),
                },
            )
            execution = Execution(
                approval_id=row.id,
                action=row.action,
                target=row.target,
                reason=row.reason,
                requested_by=row.requested_by or claims.user_id,
                approved_by=claims.user_id,
                sole_approver=sole,
                payload=dict(row.payload or {}),
            )
        else:  # a second admin rejects it, or the requester withdraws it
            row.status, row.decided_by, row.decided_at = "rejected", claims.user_id, now
            await audit.record(
                session, actor=actor, action="approval.rejected", target=str(row.id), metadata=meta
            )
        view = _view(row)
    if expired:
        raise ConflictError("approval_expired", "This approval expired. Request it again.")
    if execution is not None:
        await execute(execution)
        view = view.model_copy(update={"status": "executed"})
    return view


async def list_approvals(claims: SessionClaims, status: Status | None, limit: int) -> list[ApprovalView]:
    async with db_session(_ctx(claims)) as session:
        await _expire_stale(session, datetime.now(UTC))
        stmt = select(AdminApproval, User.email).outerjoin(User, User.id == AdminApproval.requested_by)
        if status:
            stmt = stmt.where(AdminApproval.status == status)
        rows = (await session.execute(stmt.order_by(AdminApproval.requested_at.desc()).limit(limit))).all()
        return [_view(a, email) for a, email in rows]


# ---- routes ----

router = APIRouter(prefix="/admin/approvals", tags=["admin"])
Code = Annotated[str | None, Field(pattern=stepup.CODE_PATTERN)]


class CreateApprovalRequest(BaseModel):
    action: str = Field(max_length=64)
    target: str = Field(max_length=256)
    payload: dict[str, str] = Field(default_factory=dict, max_length=8)
    reason: str = Field(max_length=200)
    code: Code = None


class DecideRequest(BaseModel):
    code: Code = None


@router.get("")
async def get_approvals(
    claims: rbac.ApprovalsView,
    status: Annotated[Status | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[ApprovalView]:
    return await list_approvals(claims, status, limit)


@router.post("", response_model=None)
async def create_approval(
    body: CreateApprovalRequest, claims: rbac.ApprovalsView
) -> BaseModel | JSONResponse:
    """Request a critical action directly (the action routes call the same path)."""
    return await run(
        claims,
        action=body.action,
        target=body.target,
        reason=body.reason,
        code=body.code,
        payload=body.payload,
    )


@router.post("/{approval_id}/approve")
async def approve(approval_id: uuid.UUID, body: DecideRequest, claims: rbac.ApprovalsView) -> ApprovalView:
    return await decide(claims, approval_id, approve=True, code=body.code)


@router.post("/{approval_id}/reject")
async def reject(approval_id: uuid.UUID, body: DecideRequest, claims: rbac.ApprovalsView) -> ApprovalView:
    return await decide(claims, approval_id, approve=False, code=body.code)
