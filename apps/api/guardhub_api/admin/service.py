"""Admin basics (§8.3): lists, module toggles and config, health, kill switch, AI status. The control
centre views (overview, orchestration, findings, audit, monitoring) are in admin/center.py.

Runs under the 'admin' RLS context. Callers must already have passed `rbac.require` (role and
console role re-read from the DB, MFA complete). It never exposes secrets: no password hashes, TOTP secrets
or token hashes.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel
from sqlalchemy import select

from guardhub_api.active import kill
from guardhub_api.admin import approvals
from guardhub_api.ai.provider import AIStatus
from guardhub_api.ai.provider import status as ai_status
from guardhub_api.auth import rbac, sessions
from guardhub_api.auth import repository as user_repo
from guardhub_api.auth.security import SessionClaims
from guardhub_api.common import audit
from guardhub_api.common.redis import get_redis
from guardhub_api.config import get_settings
from guardhub_api.db.models import Module, User
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.findings.contract_gen import ACTIVE_CHECK_IDS
from guardhub_api.health import service as health
from guardhub_api.modules import registry, status
from guardhub_api.scans import repository as scan_repo
from guardhub_api.scans import service as scan_service
from guardhub_api.scans.schemas import ScanSummary


class AdminUserView(BaseModel):
    id: uuid.UUID
    email: str
    role: str
    admin_role: str | None = None  # the console role (RBAC), admins only
    locale: str
    totp_enabled: bool
    created_at: datetime
    disabled_at: datetime | None = None
    last_login_at: datetime | None = None
    sessions: int = 0


def _ctx(claims: SessionClaims) -> DbContext:
    return DbContext(role="admin", user_id=claims.user_id)


async def list_users(claims: SessionClaims, limit: int, offset: int) -> list[AdminUserView]:
    async with db_session(_ctx(claims)) as session:
        users = await user_repo.list_users(session, limit, offset)
    return [
        AdminUserView(
            id=u.id,
            email=u.email,
            role=u.role,
            admin_role=u.admin_role,
            locale=u.locale,
            totp_enabled=u.totp_enabled,
            created_at=u.created_at,
            disabled_at=u.disabled_at,
            last_login_at=u.last_login_at,
            sessions=len(await sessions.list_sessions(get_redis(), u.id)),
        )
        for u in users
    ]


async def list_scans(claims: SessionClaims, limit: int, offset: int) -> list[ScanSummary]:
    async with db_session(_ctx(claims)) as session:
        return await scan_service.summaries(session, await scan_repo.list_recent(session, limit, offset))


async def list_modules(claims: SessionClaims) -> list[registry.ModuleView]:
    async with db_session(_ctx(claims)) as session:
        return await registry.list_modules(session)


async def module_status(claims: SessionClaims) -> status.ModuleStatusView:
    async with db_session(_ctx(claims)) as session:
        return await status.module_status(session)


async def toggle_module(claims: SessionClaims, key: str, enabled: bool) -> registry.ModuleView:
    async with db_session(_ctx(claims)) as session:
        return await registry.set_enabled(session, key=key, enabled=enabled, actor=f"admin:{claims.user_id}")


async def module_config(
    claims: SessionClaims, key: str, *, maintenance: bool | None, min_plan: str | None
) -> registry.ModuleView:
    async with db_session(_ctx(claims)) as session:
        return await registry.set_config(
            session, key=key, actor=f"admin:{claims.user_id}", maintenance=maintenance, min_plan=min_plan
        )


async def latest_health(claims: SessionClaims) -> list[health.HealthRow]:
    async with db_session(_ctx(claims)) as session:
        return await health.latest(session)


async def active_kill_state(scan_id: uuid.UUID | None) -> kill.KillState:
    return await kill.state(get_redis(), scan_id)


async def engage_active_kill(claims: SessionClaims, *, scan_id: uuid.UUID | None) -> kill.KillState:
    """ADR-0008 §3. The key is set before anything else, then audited (active.kill). One click,
    no step-up, for every console role: stopping must never wait."""
    redis = get_redis()
    target = "global" if scan_id is None else str(scan_id)
    await kill.engage(redis, scan_id)
    async with db_session(_ctx(claims)) as session:
        await audit.record(session, actor=f"admin:{claims.user_id}", action="active.kill", target=target)
    return kill.KillState(scope=target, engaged=True)


@approvals.executor("active.release")
async def release_active_kill(e: approvals.Execution) -> kill.KillState:
    """ADR-0008 §3. A critical action (approved): the key is removed only after the audit row
    (active.unkill) is committed."""
    scan_id = None if e.target == "global" else uuid.UUID(e.target)
    async with db_session(e.ctx) as session:
        await audit.record(
            session, actor=e.actor, action="active.unkill", target=e.target, metadata=e.audit_meta()
        )
    await kill.release(get_redis(), scan_id)
    return kill.KillState(scope=e.target, engaged=False)


# ---- module switches: turning an active_* module ON is a critical action ----


async def needs_active_approval(claims: SessionClaims, key: str) -> bool:
    """True when switching `key` on would turn on an active check that is off now and the founder's
    approval allows it at all (otherwise the registry refuses it with its own rule)."""
    if key not in ACTIVE_CHECK_IDS or not get_settings().active_testing_approved:
        return False
    async with db_session(_ctx(claims)) as session:
        current = (await session.execute(select(Module.enabled_global).where(Module.key == key))).scalar()
    return current is False


@approvals.executor("module.active_enable")
async def enable_active_module(e: approvals.Execution) -> registry.ModuleView:
    async with db_session(e.ctx) as session:
        view = await registry.set_enabled(session, key=e.target, enabled=True, actor=e.actor)
        await audit.record(
            session, actor=e.actor, action="module.active_enabled", target=e.target, metadata=e.audit_meta()
        )
        return view


# ---- the signed-in admin's console role (RBAC) ----


class ConsoleMe(BaseModel):
    id: uuid.UUID
    email: str
    admin_role: str | None
    permissions: list[str]
    critical: dict[str, str]  # wired critical action -> the permission it needs


async def console_me(claims: SessionClaims) -> ConsoleMe:
    async with db_session(_ctx(claims)) as session:
        user = await session.get(User, claims.user_id)
    role = user.admin_role if user else None
    return ConsoleMe(
        id=claims.user_id,
        email=user.email if user else "",
        admin_role=role,
        permissions=sorted(rbac.permissions_for(role)),
        critical={k: a.permission for k, a in rbac.CRITICAL.items() if a.wired},
    )


def ai() -> AIStatus:
    return ai_status(get_settings())
