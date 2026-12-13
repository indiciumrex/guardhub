"""Admin HTTP routes (docs/architecture.md §4.5): role=admin + MFA, else 404; then each route's
console permission (auth/rbac.py, docs/admin/rbac.md), else 403 `permission_denied`."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from guardhub_api.active import owner_scan
from guardhub_api.active.kill import KillState
from guardhub_api.admin import approvals, center, service
from guardhub_api.ai.provider import AIStatus
from guardhub_api.auth import rbac, stepup
from guardhub_api.common.redis import get_redis
from guardhub_api.health.service import HealthRow
from guardhub_api.intel import service as intel
from guardhub_api.modules import status as module_status
from guardhub_api.modules.registry import ModuleView
from guardhub_api.risk import engine as risk_engine
from guardhub_api.risk import policy as risk_policy
from guardhub_api.risk import service as risk
from guardhub_api.risk import sla as risk_sla
from guardhub_api.scans.schemas import ScanSummary

router = APIRouter(prefix="/admin", tags=["admin"])

Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0, le=100_000)]


class ToggleModuleRequest(BaseModel):
    enabled_global: bool
    # Switching an active_* module ON is a critical action (docs/admin/rbac.md); off never is.
    reason: str = Field(default="", max_length=200)
    code: str | None = Field(default=None, pattern=stepup.CODE_PATTERN)


@router.get("/users")
async def users(claims: rbac.UsersView, limit: Limit = 50, offset: Offset = 0) -> list[service.AdminUserView]:
    return await service.list_users(claims, limit, offset)


@router.get("/scans")
async def scans(claims: rbac.ScansView, limit: Limit = 50, offset: Offset = 0) -> list[ScanSummary]:
    return await service.list_scans(claims, limit, offset)


@router.get("/modules")
async def modules(claims: rbac.ConsoleView) -> list[ModuleView]:
    return await service.list_modules(claims)


@router.patch("/modules/{key}", response_model=None)
async def toggle_module(
    key: str, body: ToggleModuleRequest, claims: rbac.ModulesManage
) -> ModuleView | JSONResponse:
    if body.enabled_global and await service.needs_active_approval(claims, key):
        result = await approvals.run(
            claims, action="module.active_enable", target=key, reason=body.reason, code=body.code
        )
        return result if isinstance(result, JSONResponse) else ModuleView.model_validate(result)
    return await service.toggle_module(claims, key, body.enabled_global)


@router.get("/health")
async def health(claims: rbac.ConsoleView) -> list[HealthRow]:
    return await service.latest_health(claims)


@router.get("/audit")
async def audit(
    claims: rbac.AuditRead,
    *,
    limit: Limit = 100,
    offset: Offset = 0,
    action: Annotated[str | None, Query(max_length=64)] = None,
    actor: Annotated[str | None, Query(max_length=128)] = None,
    target: Annotated[str | None, Query(max_length=256)] = None,
) -> list[center.AuditDetail]:
    """Newest first; `action` is a prefix (e.g. "module."), actor and target are exact."""
    return await center.audit_log(
        claims, limit=limit, offset=offset, action=action, actor=actor, target=target
    )


class ActiveKillRequest(BaseModel):
    engaged: bool
    scan_id: uuid.UUID | None = None  # None: every active scan
    # Releasing is a critical action (step-up code + reason + approval). Engaging needs neither.
    reason: str = Field(default="", max_length=200)
    code: str | None = Field(default=None, pattern=stepup.CODE_PATTERN)


@router.get("/active/kill")
async def active_kill_state(claims: rbac.ConsoleView, scan_id: uuid.UUID | None = None) -> KillState:
    return await service.active_kill_state(scan_id)


@router.post("/active/kill", response_model=None)
async def active_kill(body: ActiveKillRequest, claims: rbac.ActiveKill) -> KillState | JSONResponse:
    """The active-test kill switch (ADR-0008 §3): stops every active request within ~1 s.

    Engaging stays one click for every console role, with nothing else asked. Releasing needs
    `active.release`, a current authenticator code, a reason and an approval."""
    if body.engaged:
        return await service.engage_active_kill(claims, scan_id=body.scan_id)
    target = "global" if body.scan_id is None else str(body.scan_id)
    result = await approvals.run(
        claims, action="active.release", target=target, reason=body.reason, code=body.code
    )
    return result if isinstance(result, JSONResponse) else KillState.model_validate(result)


@router.get("/active/owner-scan")
async def owner_scan_readiness(claims: rbac.ScansView) -> owner_scan.OwnerScanReadiness:
    """What still blocks an active scan of a GuardHub-owned target (the four locks + a target)."""
    return await owner_scan.readiness(claims, get_redis())


@router.post("/active/owner-scan", status_code=202)
async def start_owner_scan(
    body: owner_scan.OwnerScanRequest, claims: rbac.ScansOperate
) -> owner_scan.OwnerScanStarted:
    """Active checks on an admin trusted domain (owned, proven), only when every lock allows it."""
    return await owner_scan.start(claims, get_redis(), body)


@router.get("/me")
async def me(claims: rbac.ConsoleView) -> service.ConsoleMe:
    """The signed-in admin's console role, permissions and the critical actions (for the web)."""
    return await service.console_me(claims)


@router.get("/ai")
async def ai(claims: rbac.ConsoleView) -> AIStatus:
    return service.ai()


# ---- admin control centre (GUARDHUB_STANDARDS §8.3) ----

Locale = Annotated[str, Query(pattern=r"^[A-Za-z-]{2,8}$")]
Lifecycle = Annotated[str | None, Query(pattern=r"^(queued|running|completed|failed|timed_out|cancelled)$")]


class ModuleConfigRequest(BaseModel):
    maintenance: bool | None = None
    min_plan: str | None = Field(default=None, max_length=16)


class TriageRequest(BaseModel):
    status: str = Field(max_length=32)
    note: str = Field(default="", max_length=500)


@router.get("/overview")
async def overview(claims: rbac.ConsoleView) -> center.OverviewView:
    return await center.overview(claims, get_redis())


@router.get("/modules/stats")
async def module_stats(claims: rbac.ConsoleView) -> list[center.ModuleStats]:
    return await center.module_stats(claims)


@router.get("/modules/status")
async def modules_status(claims: rbac.ConsoleView) -> module_status.ModuleStatusView:
    """Modules & status (read-only, every admin): registry + lab scorecards, the changelog from
    migrations and the audit trail, and the same summary as GET /public/plans."""
    return await service.module_status(claims)


@router.patch("/modules/{key}/config")
async def module_config(key: str, body: ModuleConfigRequest, claims: rbac.ModulesManage) -> ModuleView:
    return await service.module_config(claims, key, maintenance=body.maintenance, min_plan=body.min_plan)


@router.get("/modules/{key}/changelog")
async def module_changelog(key: str, claims: rbac.ConsoleView) -> list[center.AuditDetail]:
    return await center.module_changelog(claims, key)


@router.get("/orchestration")
async def orchestration(claims: rbac.ScansView) -> center.OrchestrationView:
    return await center.orchestration(claims, get_redis())


@router.get("/scans/detailed")
async def scans_detailed(
    claims: rbac.ScansView, stage: Lifecycle = None, limit: Limit = 50, offset: Offset = 0
) -> list[center.AdminScanView]:
    return await center.list_scans(claims, stage=stage, limit=limit, offset=offset)


@router.get("/scans/{scan_id}")
async def scan_detail(scan_id: uuid.UUID, claims: rbac.ScansView) -> center.AdminScanView:
    return await center.get_scan(claims, scan_id)


@router.post("/scans/{scan_id}/cancel")
async def scan_cancel(scan_id: uuid.UUID, claims: rbac.ScansOperate) -> center.AdminScanView:
    return await center.cancel_scan(claims, get_redis(), scan_id)


@router.post("/scans/{scan_id}/rerun")
async def scan_rerun(scan_id: uuid.UUID, claims: rbac.ScansOperate) -> center.AdminScanView:
    return await center.rerun_scan(claims, get_redis(), scan_id)


@router.get("/scans/{scan_id}/risk")
async def scan_risk(scan_id: uuid.UUID, claims: rbac.FindingsView, locale: Locale = "en") -> center.RiskView:
    return await center.scan_risk(claims, scan_id, locale)


@router.get("/findings")
async def findings(
    claims: rbac.FindingsView,
    *,
    severity: Annotated[str | None, Query(pattern=r"^(critical|high|medium|low|info)$")] = None,
    check_id: Annotated[str | None, Query(max_length=64)] = None,
    triage: Annotated[str | None, Query(pattern=r"^(new|verified|accepted|false_positive|resolved)$")] = None,
    limit: Limit = 50,
    offset: Offset = 0,
    locale: Locale = "en",
) -> list[center.FindingGroupView]:
    return await center.list_findings(
        claims,
        severity=severity,
        check_id=check_id,
        triage=triage,
        limit=limit,
        offset=offset,
        locale=locale,
        redis=get_redis(),
    )


@router.put("/findings/{fingerprint}/triage")
async def finding_triage(
    fingerprint: Annotated[str, Field(max_length=128)], body: TriageRequest, claims: rbac.FindingsTriage
) -> center.TriageView:
    return await center.set_triage(claims, fingerprint, body.status, body.note)


@router.get("/intel/status")
async def intel_status(claims: rbac.IntelView) -> intel.IntelStatus:
    """Threat-intel feed freshness (CISA KEV, FIRST EPSS; §18). The scanner fetches, the API reads."""
    return await intel.status(get_redis())


# ---- risk, policy and SLA (docs/admin/risk-policy-sla.md) ----

Band = Annotated[str | None, Query(pattern=r"^P[1-4]$")]
SlaFilter = Annotated[str | None, Query(pattern=r"^(on_track|due_soon|breached|met|not_applicable)$")]


class CriticalityRequest(BaseModel):
    criticality: risk_engine.Criticality


@router.get("/risk/findings")
async def risk_findings(
    claims: rbac.FindingsView,
    *,
    band: Band = None,
    sla: SlaFilter = None,
    include_excluded: bool = False,
    limit: Limit = 50,
    offset: Offset = 0,
    locale: Locale = "en",
) -> list[risk.PrioritisedFinding]:
    """Finding groups, most urgent first, each with its factors, fired rules, duplicates and SLA."""
    return await risk.prioritised(
        claims,
        get_redis(),
        band=band,
        sla_status=sla,
        include_excluded=include_excluded,
        limit=limit,
        offset=offset,
        locale=locale,
    )


@router.get("/risk/summary")
async def risk_summary(claims: rbac.FindingsView, locale: Locale = "en") -> risk.SlaSummary:
    return await risk.summary(claims, get_redis(), locale)


@router.get("/risk/settings")
async def risk_settings(claims: rbac.FindingsView) -> risk.RiskSettingsView:
    return await risk.settings_view(claims)


@router.put("/risk/policy")
async def risk_policy_update(
    body: risk_policy.PolicyConfig, claims: rbac.ConfigManage
) -> risk.RiskSettingsView:
    return await risk.set_policy(claims, body)


@router.put("/risk/sla")
async def risk_sla_update(body: risk_sla.SlaTargets, claims: rbac.ConfigManage) -> risk.RiskSettingsView:
    return await risk.set_sla(claims, body)


@router.get("/risk/assets")
async def risk_assets(
    claims: rbac.FindingsView,
    criticality: Annotated[str | None, Query(pattern=r"^(low|medium|high|critical)$")] = None,
    limit: Limit = 50,
    offset: Offset = 0,
) -> list[risk.AssetView]:
    return await risk.list_assets(claims, criticality=criticality, limit=limit, offset=offset)


@router.put("/projects/{project_id}/criticality")
async def project_criticality(
    project_id: uuid.UUID, body: CriticalityRequest, claims: rbac.FindingsTriage
) -> risk.AssetView:
    """Asset criticality is a risk judgement, like triage: it needs `findings.triage`."""
    return await risk.set_criticality(claims, project_id, body.criticality)


@router.get("/monitoring")
async def monitoring(claims: rbac.ConsoleView) -> center.MonitoringView:
    return await center.monitoring(claims, get_redis())
