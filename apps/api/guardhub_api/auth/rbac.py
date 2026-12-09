"""Admin console RBAC (docs/admin/rbac.md): roles, permissions and the critical actions.

- Every console user has `users.role = 'admin'` (so RLS is unchanged) and a console role in
  `users.admin_role` (migration 0031). The role is re-read from the database on every request.
- Deny by default: a permission is granted only when the role's row in `MATRIX` lists it. An
  admin without a console role (NULL) or with an unknown one has no permission at all.
- Every `/api/v1/admin/*` route depends on `require(permission)`; a unit test fails the build if
  one does not. `require` keeps the AdminSession guarantees (full MFA session + admin role from
  the database, else 404) and then checks the permission (403 `permission_denied`).
- `CRITICAL` lists the actions that need step-up MFA (a current authenticator code) and an
  approval (admin/approvals.py). Arming the active-test kill switch is deliberately NOT critical:
  it stays one click for every console role.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from functools import cache
from typing import Annotated, Final, Literal, get_args

from fastapi import Depends

from guardhub_api.auth import service
from guardhub_api.auth.deps import OptionalSession
from guardhub_api.auth.security import SessionClaims
from guardhub_api.common.errors import ForbiddenError, NotFoundError, UnauthenticatedError

AdminRole = Literal[
    "super_admin",
    "system_admin",
    "security_admin",
    "module_manager",
    "scan_operator",
    "support",
    "finance",
    "analyst",
]
ROLES: Final[tuple[str, ...]] = get_args(AdminRole)

Permission = Literal[
    "console.view",
    "scans.view",
    "scans.operate",
    "active.kill",
    "active.release",
    "modules.manage",
    "findings.view",
    "findings.triage",
    "audit.read",
    "users.view",
    "users.manage",
    "roles.assign",
    "approvals.view",
    "tenants.view",
    "tenants.manage",
    "support.request",
    "support.approve",
    "billing.view",
    "billing.manage",
    "plans.assign",
    "config.view",
    "config.manage",
    "integrations.view",
    "integrations.manage",
    "reports.view",
    "reports.manage",
    "alerts.manage",
    "intel.view",
    "cost.view",
]
PERMISSIONS: Final[tuple[str, ...]] = get_args(Permission)

_EVERY_ROLE: Final = frozenset({"console.view", "active.kill"})  # arming the kill switch: everyone

MATRIX: Final[dict[str, frozenset[str]]] = {
    "super_admin": frozenset(PERMISSIONS),
    "system_admin": _EVERY_ROLE
    | {
        "scans.view",
        "scans.operate",
        "active.release",
        "modules.manage",
        "findings.view",
        "audit.read",
        "users.view",
        "approvals.view",
        "tenants.view",
        "config.view",
        "config.manage",
        "integrations.view",
        "integrations.manage",
        "reports.view",
        "reports.manage",
        "alerts.manage",
        "cost.view",
    },
    "security_admin": _EVERY_ROLE
    | {
        "scans.view",
        "active.release",
        "findings.view",
        "findings.triage",
        "audit.read",
        "users.view",
        "users.manage",
        "approvals.view",
        "tenants.view",
        "support.approve",
        "config.view",
        "integrations.view",
        "reports.view",
        "alerts.manage",
        "intel.view",
    },
    "module_manager": _EVERY_ROLE
    | {"scans.view", "modules.manage", "findings.view", "approvals.view", "reports.view"},
    "scan_operator": _EVERY_ROLE | {"scans.view", "scans.operate", "findings.view"},
    "support": _EVERY_ROLE | {"scans.view", "users.view", "tenants.view", "support.request"},
    "finance": _EVERY_ROLE | {"billing.view", "billing.manage", "cost.view", "reports.view"},
    "analyst": _EVERY_ROLE | {"scans.view", "findings.view", "reports.view", "intel.view"},
}


def permissions_for(role: str | None) -> frozenset[str]:
    """The permissions of a console role; nothing for NULL or an unknown role (deny by default)."""
    return MATRIX.get(role or "", frozenset())


def allowed(role: str | None, permission: str) -> bool:
    return permission in permissions_for(role)


def roles_with(permission: str) -> tuple[str, ...]:
    return tuple(r for r in ROLES if permission in MATRIX[r])


# ---- critical actions (step-up MFA + approval) ----


@dataclass(frozen=True, slots=True)
class CriticalAction:
    key: str
    permission: str  # held by whoever approves (and by the requester, unless `request` says else)
    subject_is_user: bool  # the target is an account: it never approves its own case
    wired: bool  # False: defined for a later feature, refused until then
    request: str | None = None  # a different permission to REQUEST it (support access)

    @property
    def request_permission(self) -> str:
        return self.request or self.permission


CRITICAL: Final[dict[str, CriticalAction]] = {
    a.key: a
    for a in (
        CriticalAction("admin.role_assign", "roles.assign", subject_is_user=True, wired=True),
        CriticalAction("active.release", "active.release", subject_is_user=False, wired=True),
        CriticalAction("user.admin_disable", "users.manage", subject_is_user=True, wired=True),
        CriticalAction("user.admin_enable", "users.manage", subject_is_user=True, wired=True),
        CriticalAction("user.two_factor_reset", "users.manage", subject_is_user=True, wired=True),
        CriticalAction("module.active_enable", "modules.manage", subject_is_user=False, wired=True),
        CriticalAction("config.security_change", "config.manage", subject_is_user=False, wired=False),
        # A customer account (docs/admin/tenants.md): never an admin, so it never approves.
        CriticalAction("tenant.suspend", "tenants.manage", subject_is_user=True, wired=True),
        CriticalAction("tenant.unsuspend", "tenants.manage", subject_is_user=True, wired=True),
        CriticalAction("tenant.archive", "tenants.manage", subject_is_user=True, wired=True),
        CriticalAction("tenant.unarchive", "tenants.manage", subject_is_user=True, wired=True),
        # Support access (docs/admin/support-access.md): requested with support.request, approved
        # with support.approve; the target is the customer, who is never an approver.
        CriticalAction(
            "support.access", "support.approve", subject_is_user=False, wired=True, request="support.request"
        ),
    )
}


# ---- enforcement ----

_PERMISSION_OF: dict[Callable[..., Awaitable[SessionClaims]], str] = {}


def permission_of(dependency: object) -> str | None:
    """The permission a `require(...)` dependency enforces (None for any other callable)."""
    for fn, permission in _PERMISSION_OF.items():
        if fn is dependency:
            return permission
    return None


async def console_role(user_id: uuid.UUID) -> str | None:
    """The console role re-read from the database; NotFoundError unless the account is an admin."""
    role, admin_role = await service.current_roles(user_id)
    if role != "admin":
        raise NotFoundError("not_found", "Not found.")
    return admin_role


async def check(claims: SessionClaims, permission: str) -> None:
    """Inside a route: the caller (already an admin) must also hold `permission` right now."""
    if not allowed(await console_role(claims.user_id), permission):
        raise ForbiddenError("permission_denied", "Your console role does not allow this.")


@cache
def require(permission: str, *, hidden: bool = False) -> Callable[..., Awaitable[SessionClaims]]:
    """A FastAPI dependency: full MFA session + admin role (from the DB) + `permission`.

    hidden=False keeps AdminSession's answers (401 signed out, 403 before MFA, 404 not an admin);
    hidden=True answers 404 to everything but an admin (the trusted-domain routes' rule)."""
    if permission not in PERMISSIONS:
        raise ValueError(f"unknown permission {permission!r}")

    async def dependency(claims: OptionalSession) -> SessionClaims:
        hide = NotFoundError("not_found", "Not found.")
        if claims is None:
            raise hide if hidden else UnauthenticatedError("not_authenticated", "Please sign in.")
        if not claims.mfa:
            raise (
                hide
                if hidden
                else ForbiddenError("mfa_required", "Complete two-factor authentication first.")
            )
        try:
            role = await console_role(claims.user_id)
        except UnauthenticatedError:
            if hidden:
                raise hide from None
            raise
        if not allowed(role, permission):
            raise ForbiddenError("permission_denied", "Your console role does not allow this.")
        return claims

    dependency.__name__ = f"require_{permission.replace('.', '_')}{'_hidden' if hidden else ''}"
    _PERMISSION_OF[dependency] = permission
    return dependency


ConsoleView = Annotated[SessionClaims, Depends(require("console.view"))]
ScansView = Annotated[SessionClaims, Depends(require("scans.view"))]
ScansOperate = Annotated[SessionClaims, Depends(require("scans.operate"))]
ScansViewHidden = Annotated[SessionClaims, Depends(require("scans.view", hidden=True))]
ScansOperateHidden = Annotated[SessionClaims, Depends(require("scans.operate", hidden=True))]
ActiveKill = Annotated[SessionClaims, Depends(require("active.kill"))]
ModulesManage = Annotated[SessionClaims, Depends(require("modules.manage"))]
FindingsView = Annotated[SessionClaims, Depends(require("findings.view"))]
FindingsTriage = Annotated[SessionClaims, Depends(require("findings.triage"))]
AuditRead = Annotated[SessionClaims, Depends(require("audit.read"))]
UsersView = Annotated[SessionClaims, Depends(require("users.view"))]
UsersManage = Annotated[SessionClaims, Depends(require("users.manage"))]
RolesAssign = Annotated[SessionClaims, Depends(require("roles.assign"))]
ApprovalsView = Annotated[SessionClaims, Depends(require("approvals.view"))]
BillingView = Annotated[SessionClaims, Depends(require("billing.view"))]
BillingManage = Annotated[SessionClaims, Depends(require("billing.manage"))]
PlansAssign = Annotated[SessionClaims, Depends(require("plans.assign"))]  # super_admin only
ConfigView = Annotated[SessionClaims, Depends(require("config.view"))]
ConfigManage = Annotated[SessionClaims, Depends(require("config.manage"))]
IntegrationsView = Annotated[SessionClaims, Depends(require("integrations.view"))]
IntegrationsManage = Annotated[SessionClaims, Depends(require("integrations.manage"))]
ReportsView = Annotated[SessionClaims, Depends(require("reports.view"))]
ReportsManage = Annotated[SessionClaims, Depends(require("reports.manage"))]
AlertsManage = Annotated[SessionClaims, Depends(require("alerts.manage"))]
IntelView = Annotated[SessionClaims, Depends(require("intel.view"))]
CostView = Annotated[SessionClaims, Depends(require("cost.view"))]
TenantsView = Annotated[SessionClaims, Depends(require("tenants.view"))]
TenantsManage = Annotated[SessionClaims, Depends(require("tenants.manage"))]
SupportRequest = Annotated[SessionClaims, Depends(require("support.request"))]
