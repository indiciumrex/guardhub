"""Admin RBAC (docs/admin/rbac.md): the permission table, deny by default, the `require`
dependency, the critical-action catalogue, and that EVERY /api/v1/admin route checks a
permission. No DB/Redis."""

from __future__ import annotations

import uuid

import pytest
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute, iter_route_contexts

from guardhub_api.admin import approvals
from guardhub_api.auth import rbac, stepup
from guardhub_api.auth.security import SessionClaims, issue_session
from guardhub_api.common.errors import (
    ForbiddenError,
    NotFoundError,
    UnauthenticatedError,
    UnprocessableError,
)
from guardhub_api.main import app

# The table as documented in docs/admin/rbac.md. A change here is a deliberate change of who may
# do what: update the doc in the same commit.
EXPECTED: dict[str, set[str]] = {
    "super_admin": set(rbac.PERMISSIONS),
    "system_admin": {
        "console.view", "active.kill", "scans.view", "scans.operate", "active.release", "modules.manage",
        "findings.view", "audit.read", "users.view", "approvals.view", "tenants.view", "config.view",
        "config.manage", "integrations.view", "integrations.manage", "reports.view", "reports.manage",
        "alerts.manage", "cost.view",
    },
    "security_admin": {
        "console.view", "active.kill", "scans.view", "active.release", "findings.view", "findings.triage",
        "audit.read", "users.view", "users.manage", "approvals.view", "tenants.view", "support.approve",
        "config.view", "integrations.view", "reports.view", "alerts.manage", "intel.view",
    },
    "module_manager": {
        "console.view", "active.kill", "scans.view", "modules.manage", "findings.view", "approvals.view",
        "reports.view",
    },
    "scan_operator": {"console.view", "active.kill", "scans.view", "scans.operate", "findings.view"},
    "support": {"console.view", "active.kill", "scans.view", "users.view", "tenants.view", "support.request"},
    "finance": {"console.view", "active.kill", "billing.view", "billing.manage", "cost.view", "reports.view"},
    "analyst": {"console.view", "active.kill", "scans.view", "findings.view", "reports.view", "intel.view"},
}  # fmt: skip

# Every admin route and the permission it needs. A new admin route must be added here.
ROUTES: dict[tuple[str, str], str] = {
    ("GET", "/api/v1/admin/users"): "users.view",
    ("GET", "/api/v1/admin/scans"): "scans.view",
    ("GET", "/api/v1/admin/modules"): "console.view",
    ("PATCH", "/api/v1/admin/modules/{key}"): "modules.manage",
    ("GET", "/api/v1/admin/health"): "console.view",
    ("GET", "/api/v1/admin/audit"): "audit.read",
    ("GET", "/api/v1/admin/active/kill"): "console.view",
    ("POST", "/api/v1/admin/active/kill"): "active.kill",
    ("GET", "/api/v1/admin/active/owner-scan"): "scans.view",
    ("POST", "/api/v1/admin/active/owner-scan"): "scans.operate",
    ("GET", "/api/v1/admin/me"): "console.view",
    ("GET", "/api/v1/admin/ai"): "console.view",
    ("GET", "/api/v1/admin/overview"): "console.view",
    ("GET", "/api/v1/admin/modules/stats"): "console.view",
    ("GET", "/api/v1/admin/modules/status"): "console.view",
    ("PATCH", "/api/v1/admin/modules/{key}/config"): "modules.manage",
    ("GET", "/api/v1/admin/modules/{key}/changelog"): "console.view",
    ("GET", "/api/v1/admin/orchestration"): "scans.view",
    ("GET", "/api/v1/admin/scans/detailed"): "scans.view",
    ("GET", "/api/v1/admin/scans/{scan_id}"): "scans.view",
    ("POST", "/api/v1/admin/scans/{scan_id}/cancel"): "scans.operate",
    ("POST", "/api/v1/admin/scans/{scan_id}/rerun"): "scans.operate",
    ("GET", "/api/v1/admin/scans/{scan_id}/risk"): "findings.view",
    ("GET", "/api/v1/admin/findings"): "findings.view",
    ("PUT", "/api/v1/admin/findings/{fingerprint}/triage"): "findings.triage",
    ("GET", "/api/v1/admin/intel/status"): "intel.view",
    # cost & resource visibility, docs/admin/cost.md
    ("GET", "/api/v1/admin/cost"): "cost.view",
    ("PUT", "/api/v1/admin/cost/prices"): "config.manage",
    # anomaly detection skeleton (off until real traffic), docs/admin/anomaly.md
    ("GET", "/api/v1/admin/anomaly/status"): "audit.read",
    # risk, policy and SLA, docs/admin/risk-policy-sla.md
    ("GET", "/api/v1/admin/risk/findings"): "findings.view",
    ("GET", "/api/v1/admin/risk/summary"): "findings.view",
    ("GET", "/api/v1/admin/risk/settings"): "findings.view",
    ("PUT", "/api/v1/admin/risk/policy"): "config.manage",
    ("PUT", "/api/v1/admin/risk/sla"): "config.manage",
    ("GET", "/api/v1/admin/risk/assets"): "findings.view",
    ("PUT", "/api/v1/admin/projects/{project_id}/criticality"): "findings.triage",
    ("GET", "/api/v1/admin/monitoring"): "console.view",
    ("GET", "/api/v1/admin/trusted-domains"): "scans.view",
    ("POST", "/api/v1/admin/trusted-domains"): "scans.operate",
    ("POST", "/api/v1/admin/trusted-domains/{domain_id}/verify"): "scans.operate",
    ("DELETE", "/api/v1/admin/trusted-domains/{domain_id}"): "scans.operate",
    ("POST", "/api/v1/admin/trusted-domains/{domain_id}/scan"): "scans.operate",
    ("GET", "/api/v1/admin/sites"): "scans.view",
    ("POST", "/api/v1/admin/sites/{source}/{item_id}/reverify"): "scans.operate",
    ("GET", "/api/v1/admin/observe-scans"): "scans.operate",
    ("POST", "/api/v1/admin/observe-scans"): "scans.operate",
    ("GET", "/api/v1/admin/config"): "config.view",
    ("PUT", "/api/v1/admin/config/settings/{key}"): "config.manage",
    ("POST", "/api/v1/admin/config/settings/{key}/reset"): "config.manage",
    ("POST", "/api/v1/admin/config/history/{change_id}/revert"): "config.manage",
    ("GET", "/api/v1/admin/alerts"): "console.view",
    ("POST", "/api/v1/admin/alerts/{alert_id}/acknowledge"): "alerts.manage",
    ("POST", "/api/v1/admin/alerts/{alert_id}/resolve"): "alerts.manage",
    ("PUT", "/api/v1/admin/alerts/rules/{kind}"): "alerts.manage",
    ("POST", "/api/v1/admin/alerts/rules/{kind}/mute"): "alerts.manage",
    ("GET", "/api/v1/admin/reports/{kind}"): "reports.view",
    ("GET", "/api/v1/admin/report-schedules"): "reports.view",
    ("PUT", "/api/v1/admin/report-schedules/{frequency}"): "reports.manage",
    ("GET", "/api/v1/admin/integrations/keys"): "integrations.view",
    ("POST", "/api/v1/admin/integrations/keys"): "integrations.manage",
    ("POST", "/api/v1/admin/integrations/keys/{key_id}/revoke"): "integrations.manage",
    ("GET", "/api/v1/admin/integrations/traffic"): "integrations.view",
    ("GET", "/api/v1/admin/webhooks"): "integrations.view",
    ("POST", "/api/v1/admin/webhooks"): "integrations.manage",
    ("POST", "/api/v1/admin/webhooks/{webhook_id}/enabled"): "integrations.manage",
    ("POST", "/api/v1/admin/webhooks/{webhook_id}/ping"): "integrations.manage",
    ("POST", "/api/v1/admin/people/{user_id}/disable"): "users.manage",
    ("POST", "/api/v1/admin/people/{user_id}/enable"): "users.manage",
    ("POST", "/api/v1/admin/people/{user_id}/reset-two-factor"): "users.manage",
    ("PATCH", "/api/v1/admin/people/{user_id}/admin-role"): "roles.assign",
    ("GET", "/api/v1/admin/people/{user_id}/sessions"): "users.view",
    ("POST", "/api/v1/admin/people/{user_id}/sessions/end"): "users.manage",
    ("GET", "/api/v1/admin/people/security/failed-sign-ins"): "audit.read",
    ("GET", "/api/v1/admin/people/invites"): "users.view",
    ("POST", "/api/v1/admin/people/invites"): "roles.assign",
    ("POST", "/api/v1/admin/people/invites/{invite_id}/revoke"): "users.manage",
    ("GET", "/api/v1/admin/approvals"): "approvals.view",
    ("POST", "/api/v1/admin/approvals"): "approvals.view",
    ("POST", "/api/v1/admin/approvals/{approval_id}/approve"): "approvals.view",
    ("POST", "/api/v1/admin/approvals/{approval_id}/reject"): "approvals.view",
    ("GET", "/api/v1/admin/billing"): "billing.view",
    ("GET", "/api/v1/admin/billing/iyzico"): "billing.view",
    ("PUT", "/api/v1/admin/billing/plans/{key}"): "billing.manage",
    ("POST", "/api/v1/admin/billing/subscriptions"): "plans.assign",
    ("PUT", "/api/v1/admin/customers/{user_id}/plan"): "plans.assign",
    # customer (tenant) management, docs/admin/tenants.md
    ("GET", "/api/v1/admin/customers"): "tenants.view",
    ("POST", "/api/v1/admin/customers"): "tenants.manage",
    ("GET", "/api/v1/admin/customers/invites"): "tenants.view",
    ("POST", "/api/v1/admin/customers/invites/{invite_id}/revoke"): "tenants.manage",
    ("GET", "/api/v1/admin/customers/{user_id}"): "tenants.view",
    ("PATCH", "/api/v1/admin/customers/{user_id}"): "tenants.manage",
    ("POST", "/api/v1/admin/customers/{user_id}/set-password-link"): "tenants.manage",
    ("POST", "/api/v1/admin/customers/{user_id}/suspend"): "tenants.manage",
    ("POST", "/api/v1/admin/customers/{user_id}/unsuspend"): "tenants.manage",
    ("POST", "/api/v1/admin/customers/{user_id}/archive"): "tenants.manage",
    ("POST", "/api/v1/admin/customers/{user_id}/unarchive"): "tenants.manage",
    ("GET", "/api/v1/admin/customers/{user_id}/modules"): "tenants.view",
    ("PUT", "/api/v1/admin/customers/{user_id}/modules/{key}"): "tenants.manage",
    ("PUT", "/api/v1/admin/customers/{user_id}/limits"): "tenants.manage",
    ("GET", "/api/v1/admin/customers/{user_id}/access"): "tenants.view",
    ("POST", "/api/v1/admin/customers/{user_id}/api-keys/{key_id}/revoke"): "tenants.manage",
    ("POST", "/api/v1/admin/customers/{user_id}/api-keys/revoke-all"): "tenants.manage",
    ("POST", "/api/v1/admin/customers/{user_id}/sessions/end"): "tenants.manage",
    ("POST", "/api/v1/admin/customers/{user_id}/password-reset"): "tenants.manage",
    ("GET", "/api/v1/admin/customers/{user_id}/exports"): "tenants.view",
    ("POST", "/api/v1/admin/customers/{user_id}/exports"): "tenants.manage",
    ("GET", "/api/v1/admin/customers/{user_id}/activity"): "tenants.view",
    # support access (docs/admin/support-access.md)
    ("POST", "/api/v1/admin/customers/{user_id}/support-access"): "support.request",
    ("GET", "/api/v1/admin/customers/{user_id}/support-access"): "tenants.view",
    ("GET", "/api/v1/admin/support/grants"): "tenants.view",
    ("POST", "/api/v1/admin/support/grants/{grant_id}/revoke"): "tenants.view",
    ("GET", "/api/v1/admin/support/grants/{grant_id}/projects"): "support.request",
    ("GET", "/api/v1/admin/support/grants/{grant_id}/projects/{project_id}/scans"): "support.request",
    ("GET", "/api/v1/admin/support/grants/{grant_id}/scans/{scan_id}"): "support.request",
}


def _permissions(dependant: Dependant) -> list[str]:
    found = [p] if (p := rbac.permission_of(dependant.call)) else []
    for sub in dependant.dependencies:
        found.extend(_permissions(sub))
    return found


def _admin_routes() -> dict[tuple[str, str], list[str]]:
    out: dict[tuple[str, str], list[str]] = {}
    for ctx in iter_route_contexts(app.routes):
        route, path = ctx.original_route, ctx.path or ""
        if not isinstance(route, APIRoute):
            continue
        if path == "/api/v1/admin" or path.startswith("/api/v1/admin/"):
            for method in route.methods:
                out[(method, path)] = _permissions(route.dependant)
    return out


def test_every_admin_route_requires_a_permission() -> None:
    routes = _admin_routes()
    assert len(routes) >= len(ROUTES)
    missing = sorted(k for k, perms in routes.items() if not perms)
    assert not missing, f"admin routes without rbac.require(...): {missing}"
    for key, perms in routes.items():
        assert all(p in rbac.PERMISSIONS for p in perms), key


def test_route_permission_map_is_the_documented_one() -> None:
    actual = {k: ",".join(v) for k, v in _admin_routes().items()}
    assert actual == ROUTES


def test_the_permission_table() -> None:
    assert set(rbac.ROLES) == set(EXPECTED) and len(rbac.ROLES) == 8
    for role, perms in EXPECTED.items():
        assert set(rbac.permissions_for(role)) == perms, role
    assert set(rbac.MATRIX) == set(rbac.ROLES)
    for perms in rbac.MATRIX.values():
        assert perms <= set(rbac.PERMISSIONS)


def test_deny_by_default() -> None:
    for role in (None, "", "admin", "SUPER_ADMIN", "root", "user"):
        assert rbac.permissions_for(role) == frozenset()
        assert not rbac.allowed(role, "console.view")
    assert not rbac.allowed("super_admin", "no.such_permission")


def test_arming_the_kill_switch_is_for_everyone_and_never_critical() -> None:
    assert rbac.roles_with("active.kill") == rbac.ROLES
    assert "active.kill" not in rbac.CRITICAL
    assert all(a.permission != "active.kill" for a in rbac.CRITICAL.values())
    assert rbac.CRITICAL["active.release"].permission == "active.release"


def test_only_super_admin_assigns_roles() -> None:
    assert rbac.roles_with("roles.assign") == ("super_admin",)


def test_critical_actions_and_executors() -> None:
    must = {
        "admin.role_assign",
        "active.release",
        "user.admin_disable",
        "user.admin_enable",
        "user.two_factor_reset",
        "module.active_enable",
        "config.security_change",
        "tenant.suspend",
        "tenant.archive",
        "tenant.unsuspend",
        "tenant.unarchive",
        "support.access",
    }
    assert must <= set(rbac.CRITICAL)
    for action in rbac.CRITICAL.values():
        assert action.permission in rbac.PERMISSIONS
        assert rbac.roles_with(action.permission), action.key  # someone can approve it
    wired = {k for k, a in rbac.CRITICAL.items() if a.wired}
    assert approvals.registered() == wired  # app import registered every executor
    with pytest.raises(ValueError, match="not a wired"):
        approvals.executor("config.security_change")


def _claims(*, mfa: bool = True) -> SessionClaims:
    return issue_session(user_id=uuid.uuid4(), role="admin", mfa=mfa, ttl_seconds=60)


async def test_require_keeps_admin_session_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    roles: dict[uuid.UUID, tuple[str, str | None]] = {}

    async def current_roles(user_id: uuid.UUID) -> tuple[str, str | None]:
        if user_id not in roles:
            raise UnauthenticatedError("session_invalid", "gone")
        return roles[user_id]

    monkeypatch.setattr(rbac.service, "current_roles", current_roles)
    dep = rbac.require("billing.manage")
    assert rbac.require("billing.manage") is dep and rbac.permission_of(dep) == "billing.manage"
    with pytest.raises(UnauthenticatedError):
        await dep(None)
    pre = _claims(mfa=False)
    roles[pre.user_id] = ("admin", "super_admin")
    with pytest.raises(ForbiddenError) as exc:
        await dep(pre)
    assert exc.value.code == "mfa_required"
    customer = _claims()
    roles[customer.user_id] = ("user", None)
    with pytest.raises(NotFoundError):
        await dep(customer)  # the admin surface stays undiscoverable
    no_role = _claims()
    roles[no_role.user_id] = ("admin", None)
    with pytest.raises(ForbiddenError) as exc:
        await dep(no_role)
    assert exc.value.code == "permission_denied"
    analyst = _claims()
    roles[analyst.user_id] = ("admin", "analyst")
    with pytest.raises(ForbiddenError):
        await dep(analyst)
    finance = _claims()
    roles[finance.user_id] = ("admin", "finance")
    assert await dep(finance) is finance
    with pytest.raises(ValueError, match="unknown permission"):
        rbac.require("nope.nothing")


async def test_critical_requests_are_refused_before_any_state_change(monkeypatch: pytest.MonkeyPatch) -> None:
    claims = _claims()

    async def current_roles(_: uuid.UUID) -> tuple[str, str | None]:
        return "admin", "scan_operator"

    monkeypatch.setattr(rbac.service, "current_roles", current_roles)
    with pytest.raises(UnprocessableError) as exc:
        await approvals.require_approval(
            claims, action="config.security_change", target="t", reason="why", code="123456"
        )
    assert exc.value.code == "action_not_available"  # defined, not wired yet
    with pytest.raises(UnprocessableError) as exc:
        await approvals.require_approval(
            claims, action="active.release", target="global", reason=" ", code=None
        )
    assert exc.value.code == "reason_required"
    with pytest.raises(UnprocessableError) as exc:
        await approvals.require_approval(
            claims, action="user.admin_disable", target="not-a-uuid", reason="abuse", code=None
        )
    assert exc.value.code == "approval_target_invalid"
    with pytest.raises(ForbiddenError) as exc:  # scan_operator lacks active.release
        await approvals.require_approval(
            claims, action="active.release", target="global", reason="resume", code=None
        )
    assert exc.value.code == "permission_denied"
    with pytest.raises(ForbiddenError) as exc:  # scan_operator lacks support.request
        await approvals.require_approval(
            claims, action="support.access", target=str(uuid.uuid4()), reason="customer asked", code=None
        )
    assert exc.value.code == "permission_denied"


def test_support_access_is_requested_and_approved_by_different_permissions() -> None:
    spec = rbac.CRITICAL["support.access"]
    assert spec.wired and not spec.subject_is_user
    assert spec.request_permission == "support.request" and spec.permission == "support.approve"
    assert set(rbac.roles_with("support.request")) == {"super_admin", "support"}
    assert set(rbac.roles_with("support.approve")) == {"super_admin", "security_admin"}
    # every other critical action is requested with the permission that approves it
    for key, action in rbac.CRITICAL.items():
        if key != "support.access":
            assert action.request_permission == action.permission, key


async def test_step_up_needs_a_code() -> None:
    with pytest.raises(ForbiddenError) as exc:
        await stepup.verify(_claims(), None, via="test")
    assert exc.value.code == "step_up_required"
