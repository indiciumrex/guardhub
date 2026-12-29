"""Customer (tenant) management rules without a database (docs/admin/tenants.md)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.routing import APIRoute, iter_route_contexts
from pydantic import BaseModel

from guardhub_api.admin import approvals
from guardhub_api.admin import tenants as admin_tenants
from guardhub_api.auth import rbac
from guardhub_api.db.models import CustomerExport, TenantProfile, User
from guardhub_api.findings.contract_gen import ACTIVE_CHECK_IDS, RETIRED_CHECKS, SITE_CHECK_IDS
from guardhub_api.main import app
from guardhub_api.tenants import exports, policy

SITE = [c for c in SITE_CHECK_IDS if c not in RETIRED_CHECKS]  # the checks that still run
ACTIVE = ACTIVE_CHECK_IDS[0]


def test_an_off_override_removes_a_module() -> None:
    selected = SITE[:3]
    out = policy.apply_overrides(SITE, selected, {SITE[1]: False}, lambda _k: True)
    assert out == [SITE[0], SITE[2]]


def test_an_on_override_adds_a_module_only_within_its_gate() -> None:
    selected = SITE[:1]
    gated = {SITE[2]}
    out = policy.apply_overrides(SITE, selected, {SITE[2]: True, SITE[3]: True}, lambda k: k in gated)
    assert out == [SITE[0], SITE[2]]  # SITE[3] fails the gate: not added
    assert out == sorted(out, key=SITE.index)  # catalogue order kept


def test_an_override_can_never_enable_an_active_module() -> None:
    ordered = [*SITE, *ACTIVE_CHECK_IDS]
    out = policy.apply_overrides(ordered, [SITE[0]], {ACTIVE: True}, lambda _k: True)
    assert ACTIVE not in out
    # nor can a stored OFF remove one the active-testing path chose itself
    out = policy.apply_overrides(ordered, [SITE[0], ACTIVE], {ACTIVE: False}, lambda _k: True)
    assert ACTIVE in out
    assert policy.is_active_module("active_something_new")


def test_a_retired_check_never_runs_whatever_is_stored() -> None:
    retired = next(iter(RETIRED_CHECKS))
    ordered = list(SITE_CHECK_IDS)
    out = policy.apply_overrides(ordered, [retired, SITE[0]], {retired: True}, lambda _k: True)
    assert retired not in out and SITE[0] in out
    assert policy.override_refusal(retired, True) == "override_module_retired"
    assert policy.override_refusal(retired, False) is None  # off is always allowed


def test_override_refusals(monkeypatch: pytest.MonkeyPatch) -> None:
    for enabled in (True, False):
        assert policy.override_refusal(ACTIVE, enabled) == "override_active_module"
    monkeypatch.setattr(policy.accuracy, "may_enable", lambda _k: False)
    assert policy.override_refusal(SITE[0], True) == "override_gate_not_met"
    assert policy.override_refusal(SITE[0], False) is None  # off is always allowed
    monkeypatch.setattr(policy.accuracy, "may_enable", lambda _k: True)
    assert policy.override_refusal(SITE[0], True) is None


def test_custom_limits_replace_only_what_is_set() -> None:
    assert policy.CustomLimits().merge(max_sites=3, scans_per_day=10, concurrent_scans=2) == (3, 10, 2)
    custom = policy.CustomLimits(max_sites=0, scans_per_day=None, concurrent_scans=5)
    assert custom.any and custom.merge(max_sites=3, scans_per_day=10, concurrent_scans=2) == (0, 10, 5)
    assert not policy.CustomLimits().any


def test_tenant_status_order() -> None:
    now = datetime.now(UTC)
    user = User(email="c@example.com", role="user")
    assert admin_tenants.tenant_status(user, None) == "active"
    user.disabled_at = now
    assert admin_tenants.tenant_status(user, None) == "disabled"
    profile = TenantProfile(user_id=uuid.uuid4(), suspended_at=now, suspended_reason="abuse")
    assert admin_tenants.tenant_status(user, profile) == "suspended"
    profile.archived_at, profile.archived_reason = now, "left"
    assert admin_tenants.tenant_status(user, profile) == "archived"


def test_tenant_critical_actions_are_wired_for_super_admins_only() -> None:
    for action in ("tenant.suspend", "tenant.unsuspend", "tenant.archive", "tenant.unarchive"):
        spec = rbac.CRITICAL[action]
        assert spec.wired and spec.permission == "tenants.manage" and spec.subject_is_user
        assert action in approvals.registered()
    assert rbac.roles_with("tenants.manage") == ("super_admin",)
    assert set(rbac.roles_with("tenants.view")) == {
        "super_admin",
        "system_admin",
        "security_admin",
        "support",
    }


def test_the_link_token_is_never_a_usable_password() -> None:
    assert admin_tenants.UNUSABLE_PASSWORD.startswith("!")  # never an argon2 hash ("$argon2...")
    assert admin_tenants.TOKEN_PREFIX == "ghc" and admin_tenants.INVITE_HOURS == 72


def test_an_export_past_its_expiry_reads_as_expired() -> None:
    now = datetime.now(UTC)
    row = CustomerExport(
        id=uuid.uuid4(),
        user_id=uuid.uuid4(),
        requested_by="admin",
        status="ready",
        created_at=now - timedelta(days=8),
        expires_at=now - timedelta(days=1),
        size_bytes=10,
    )
    assert exports.view(row, now).status == "expired"
    row.expires_at = now + timedelta(days=1)
    assert exports.view(row, now).status == "ready"
    assert timedelta(days=7) == exports.TTL
    assert "content" not in exports.ExportView.model_fields  # metadata only


CONTENT_FIELDS = {
    "params",
    "evidence",
    "redacted_payload",
    "location",
    "title",
    "title_key",
    "plain_summary",
    "fix_guidance",
    "fingerprint",
    "request",
    "response",
    "content",
    "target_url",
    "password_hash",
    "totp_secret",
    "key_hash",
}


def _fields(model: type[BaseModel], seen: set[type[BaseModel]]) -> set[str]:
    if model in seen:
        return set()
    seen.add(model)
    out = set(model.model_fields)
    for f in model.model_fields.values():
        for arg in [f.annotation, *getattr(f.annotation, "__args__", ())]:
            for inner in [arg, *getattr(arg, "__args__", ())]:
                if isinstance(inner, type) and issubclass(inner, BaseModel):
                    out |= _fields(inner, seen)
    return out


def _routes() -> list[tuple[str, APIRoute]]:
    return [
        (ctx.path or "", ctx.original_route)
        for ctx in iter_route_contexts(app.routes)
        if isinstance(ctx.original_route, APIRoute)
    ]


def test_admin_customer_routes_return_metadata_only() -> None:
    """The data boundary by construction: no admin customer response carries finding content,
    evidence, request/response data or secrets."""
    routes = [(p, r) for p, r in _routes() if p.startswith("/api/v1/admin/customers")]
    assert len(routes) >= 20
    for path, route in routes:
        model = route.response_model
        candidates = [model, *getattr(model, "__args__", ())]
        for m in candidates:
            if isinstance(m, type) and issubclass(m, BaseModel):
                leaked = _fields(m, set()) & CONTENT_FIELDS
                assert not leaked, (path, leaked)


def test_the_export_download_is_a_customer_route_only() -> None:
    paths = {p for p, _ in _routes()}
    assert "/api/v1/exports/{export_id}/download" in paths
    assert not any(p.startswith("/api/v1/admin") and p.endswith("/download") for p in paths)


def test_hold_state_conflicts() -> None:
    conflict = admin_tenants.state_conflict
    assert conflict("tenant.suspend", held=False, want=False) is None  # a first suspension
    assert conflict("tenant.suspend", held=True, want=False) == "already_suspended"
    assert conflict("tenant.unsuspend", held=True, want=True) is None
    assert conflict("tenant.unsuspend", held=False, want=True) == "not_suspended"
    assert conflict("tenant.archive", held=False, want=False) is None
    assert conflict("tenant.unarchive", held=False, want=True) == "not_archived"
