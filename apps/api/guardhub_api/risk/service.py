"""Risk, policy and SLA for the admin console: loading, settings and the views.

Called only after `rbac.require(...)` (admin + MFA + console permission) and reads under the
'admin' RLS context. Writes (policy, SLA days, asset criticality) are audited with the admin as
actor: `policy.updated`, `sla.updated`, `project.criticality`. Customers never see any of it.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Literal

from pydantic import BaseModel, ValidationError
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from guardhub_api.auth.security import SessionClaims
from guardhub_api.common import audit
from guardhub_api.common.errors import NotFoundError, UnprocessableError
from guardhub_api.db.models import Evidence, Finding, FindingTriage, Project, RiskSetting, Scan, User
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.findings.catalog import render_finding
from guardhub_api.findings.taxonomy import classify
from guardhub_api.intel import service as intel
from guardhub_api.risk import engine, policy, sla
from guardhub_api.risk.assess import Assessment, GroupFacts, assess_all, priority_order
from guardhub_api.risk.policy import ConditionSpec, PolicyConfig
from guardhub_api.risk.sla import SlaTargets

log = logging.getLogger("guardhub.risk")

MAX_GROUPS: Final = 5000  # the newest finding groups assessed per request (admin console scale)
LIST_LIMIT: Final = 100  # breached / due-soon items in the summary


def _ctx(claims: SessionClaims) -> DbContext:
    return DbContext(role="admin", user_id=claims.user_id)


def _actor(claims: SessionClaims) -> str:
    return f"admin:{claims.user_id}"


# --------------------------------------------------------------------------------------------
# settings
# --------------------------------------------------------------------------------------------


@dataclass(slots=True)
class Settings:
    policy: PolicyConfig
    sla: SlaTargets
    policy_updated_at: datetime | None = None
    policy_updated_by: uuid.UUID | None = None
    sla_updated_at: datetime | None = None
    sla_updated_by: uuid.UUID | None = None


async def load_settings(session: AsyncSession) -> Settings:
    """The admin's overrides, or the defaults. A stored value that no longer validates (e.g. after
    a vocabulary change) falls back to the default and is logged, never a crash."""
    rows = {r.key: r for r in (await session.execute(select(RiskSetting))).scalars()}
    out = Settings(policy=policy.DEFAULT_POLICY, sla=sla.DEFAULT_SLA)
    if (row := rows.get("policy")) is not None:
        try:
            out.policy = policy.PolicyConfig.model_validate(row.value)
            out.policy_updated_at, out.policy_updated_by = row.updated_at, row.updated_by
        except ValidationError:
            log.warning("risk_settings 'policy' does not validate; using the defaults")
    if (row := rows.get("sla")) is not None:
        try:
            out.sla = sla.SlaTargets.model_validate(row.value)
            out.sla_updated_at, out.sla_updated_by = row.updated_at, row.updated_by
        except ValidationError:
            log.warning("risk_settings 'sla' does not validate; using the defaults")
    return out


class RiskSettingsView(BaseModel):
    policy: PolicyConfig
    sla: SlaTargets
    default_policy: PolicyConfig
    default_sla: SlaTargets
    policy_updated_at: datetime | None
    policy_updated_by: str | None  # e-mail
    sla_updated_at: datetime | None
    sla_updated_by: str | None
    weights: list[engine.WeightRow]
    band_thresholds: dict[str, int]
    due_soon_percent: int
    vocabulary: list[ConditionSpec]
    flags: list[str]


async def _email(session: AsyncSession, user_id: uuid.UUID | None) -> str | None:
    if user_id is None:
        return None
    return (await session.execute(select(User.email).where(User.id == user_id))).scalar_one_or_none()


async def settings_view(claims: SessionClaims) -> RiskSettingsView:
    async with db_session(_ctx(claims)) as session:
        s = await load_settings(session)
        return RiskSettingsView(
            policy=s.policy,
            sla=s.sla,
            default_policy=policy.DEFAULT_POLICY,
            default_sla=sla.DEFAULT_SLA,
            policy_updated_at=s.policy_updated_at,
            policy_updated_by=await _email(session, s.policy_updated_by),
            sla_updated_at=s.sla_updated_at,
            sla_updated_by=await _email(session, s.sla_updated_by),
            weights=engine.weights_table(),
            band_thresholds={band: minimum for band, minimum in engine.BAND_THRESHOLDS},
            due_soon_percent=int(sla.DUE_SOON_FRACTION * 100),
            vocabulary=policy.vocabulary(),
            flags=list(policy.FLAGS),
        )


async def _store(session: AsyncSession, claims: SessionClaims, key: str, value: dict[str, Any]) -> None:
    row = await session.get(RiskSetting, key)
    now = datetime.now(UTC)
    if row is None:
        session.add(RiskSetting(key=key, value=value, updated_by=claims.user_id, updated_at=now))
    else:
        row.value, row.updated_by, row.updated_at = value, claims.user_id, now
    await session.flush()


def _rule_changes(before: policy.PolicyConfig, after: policy.PolicyConfig) -> dict[str, str]:
    old = {r.id: r for r in before.rules}
    new = {r.id: r for r in after.rules}
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = sorted(i for i in set(old) & set(new) if old[i] != new[i])
    return {
        "rules": str(len(after.rules)),
        "enabled": str(sum(r.enabled for r in after.rules)),
        "added": ",".join(added)[:500],
        "removed": ",".join(removed)[:500],
        "changed": ",".join(changed)[:500],
        "requires_reason": str(after.accepted_risk_requires_reason).lower(),
        "requires_reason_before": str(before.accepted_risk_requires_reason).lower(),
    }


async def set_policy(claims: SessionClaims, config: policy.PolicyConfig) -> RiskSettingsView:
    async with db_session(_ctx(claims)) as session:
        before = (await load_settings(session)).policy
        await _store(session, claims, "policy", config.model_dump(mode="json"))
        await audit.record(
            session,
            actor=_actor(claims),
            action="policy.updated",
            target="risk_policy",
            metadata=_rule_changes(before, config),
        )
    return await settings_view(claims)


async def set_sla(claims: SessionClaims, targets: sla.SlaTargets) -> RiskSettingsView:
    async with db_session(_ctx(claims)) as session:
        before = (await load_settings(session)).sla
        await _store(session, claims, "sla", targets.model_dump(mode="json"))
        meta = {f"{b}_from": str(before.days(b)) for b in engine.BANDS}
        meta |= {f"{b}_to": str(targets.days(b)) for b in engine.BANDS}
        await audit.record(
            session, actor=_actor(claims), action="sla.updated", target="risk_sla", metadata=meta
        )
    return await settings_view(claims)


async def accepted_risk_requires_reason(session: AsyncSession) -> bool:
    return (await load_settings(session)).policy.accepted_risk_requires_reason


# --------------------------------------------------------------------------------------------
# loading finding groups
# --------------------------------------------------------------------------------------------


@dataclass(slots=True)
class _Row:
    facts: GroupFacts
    params: dict[str, str]
    cves: list[str]
    project_name: str | None
    latest_scan_id: uuid.UUID
    occurrences: int


async def _load_rows(session: AsyncSession) -> list[_Row]:
    grouped = (
        select(
            Finding.fingerprint,
            Finding.check_id,
            Finding.finding_key,
            Finding.severity,
            func.count().label("occurrences"),
            func.min(Finding.created_at).label("first_seen"),
            func.max(Finding.created_at).label("last_seen"),
        )
        .group_by(Finding.fingerprint, Finding.check_id, Finding.finding_key, Finding.severity)
        .order_by(func.max(Finding.created_at).desc(), Finding.fingerprint)
        .limit(MAX_GROUPS)
        .subquery()
    )
    rows = (
        await session.execute(
            select(grouped, FindingTriage).outerjoin(
                FindingTriage, FindingTriage.fingerprint == grouped.c.fingerprint
            )
        )
    ).all()
    if not rows:
        return []
    prints = [r.fingerprint for r in rows]
    newest = (
        select(Finding.id)
        .where(Finding.fingerprint.in_(prints))
        .distinct(Finding.fingerprint)
        .order_by(Finding.fingerprint, Finding.created_at.desc())
    )
    latest: dict[str, tuple[Finding, Scan, str | None, Project | None]] = {}
    for found, found_scan, found_location, found_project in (
        await session.execute(
            select(Finding, Scan, Evidence.location, Project)
            .join(Scan, Scan.id == Finding.scan_id)
            .outerjoin(Evidence, Evidence.id == Finding.evidence_ref)
            .outerjoin(Project, Project.id == Scan.project_id)
            .where(Finding.id.in_(newest))
        )
    ).all():
        latest[found.fingerprint] = (found, found_scan, found_location, found_project)
    out: list[_Row] = []
    for r in rows:
        if r.fingerprint not in latest:
            continue
        finding, scan, location, project = latest[r.fingerprint]
        tri: FindingTriage | None = r.FindingTriage
        params = {str(k): str(v) for k, v in (finding.params or {}).items()}
        cls = classify(r.check_id, r.finding_key, params)
        severity = r.severity if r.severity in engine.SEVERITY_CVSS else "info"
        facts = GroupFacts(
            fingerprint=r.fingerprint,
            check_id=r.check_id,
            finding_key=r.finding_key,
            severity=severity,
            first_seen=r.first_seen,
            last_seen=r.last_seen,
            latest_status=finding.status,
            target_url=scan.target_url,
            location=location,
            has_evidence=finding.evidence_ref is not None,
            project_id=project.id if project else None,
            project_kind=project.kind if project else None,
            criticality=project.asset_criticality if project else "medium",
            triage=tri.status if tri else "new",
            triage_updated_at=tri.updated_at if tri else None,
            cwe=tuple(cls.cwe),
            cvss_score=cls.cvss_score,
        )
        out.append(
            _Row(
                facts=facts,
                params=params,
                cves=cls.cves,
                project_name=project.name if project else None,
                latest_scan_id=scan.id,
                occurrences=int(r.occurrences),
            )
        )
    return out


async def _with_threats(rows: list[_Row], redis: Redis | None) -> list[_Row]:
    if redis is None:
        return rows
    wanted = {r.facts.fingerprint: r.cves for r in rows if r.cves}
    if not wanted:
        return rows
    try:
        threats = await intel.threats_for(redis, wanted)
    except (RedisError, OSError):
        log.warning("threat intel unavailable; assessing without KEV/EPSS")
        return rows
    for r in rows:
        t = threats.get(r.facts.fingerprint)
        if t is not None:
            r.facts = r.facts.model_copy(
                update={"kev": t.kev, "ransomware": t.ransomware, "epss_percentile": t.epss_percentile}
            )
    return rows


async def _assessed(
    claims: SessionClaims, redis: Redis | None, now: datetime | None = None
) -> tuple[list[_Row], dict[str, Assessment]]:
    async with db_session(_ctx(claims)) as session:
        rows = await _load_rows(session)
        s = await load_settings(session)
    rows = await _with_threats(rows, redis)
    result = assess_all([r.facts for r in rows], config=s.policy, targets=s.sla, now=now or datetime.now(UTC))
    return rows, result


async def assessments_for(
    claims: SessionClaims, redis: Redis | None, fingerprints: list[str]
) -> dict[str, Assessment]:
    """The assessment of each given finding group (for the /admin/findings rows)."""
    if not fingerprints:
        return {}
    _rows, result = await _assessed(claims, redis)
    return {fp: result[fp] for fp in fingerprints if fp in result}


# --------------------------------------------------------------------------------------------
# views
# --------------------------------------------------------------------------------------------


class PrioritisedFinding(BaseModel):
    fingerprint: str
    check_id: str
    finding_key: str
    severity: str
    title: str
    target_url: str
    location: str | None
    project_id: uuid.UUID | None
    project_name: str | None
    asset_criticality: str
    triage: str
    occurrences: int
    first_seen: datetime
    last_seen: datetime
    latest_scan_id: uuid.UUID
    risk: Assessment


def _view(r: _Row, a: Assessment, locale: str) -> PrioritisedFinding:
    f = r.facts
    return PrioritisedFinding(
        fingerprint=f.fingerprint,
        check_id=f.check_id,
        finding_key=f.finding_key,
        severity=f.severity,
        title=render_finding(f.check_id, f.finding_key, r.params, locale).title,
        target_url=f.target_url,
        location=f.location,
        project_id=f.project_id,
        project_name=r.project_name,
        asset_criticality=f.criticality,
        triage=f.triage,
        occurrences=r.occurrences,
        first_seen=f.first_seen,
        last_seen=f.last_seen,
        latest_scan_id=r.latest_scan_id,
        risk=a,
    )


def _ordered(rows: list[_Row], result: dict[str, Assessment]) -> list[_Row]:
    return sorted(
        rows,
        key=lambda r: priority_order(r.facts.fingerprint, result[r.facts.fingerprint], r.facts.first_seen),
    )


async def prioritised(
    claims: SessionClaims,
    redis: Redis | None,
    *,
    band: str | None,
    sla_status: str | None,
    include_excluded: bool,
    limit: int,
    offset: int,
    locale: str,
) -> list[PrioritisedFinding]:
    rows, result = await _assessed(claims, redis)
    picked = []
    for r in _ordered(rows, result):
        a = result[r.facts.fingerprint]
        if a.excluded and not include_excluded:
            continue
        if band and a.band != band:
            continue
        if sla_status and a.sla.status != sla_status:
            continue
        picked.append(r)
    return [_view(r, result[r.facts.fingerprint], locale) for r in picked[offset : offset + limit]]


class SlaSummary(BaseModel):
    counts: dict[str, dict[str, int]]  # SLA status -> band -> finding groups (primaries only)
    by_band: dict[str, int]  # open, non-excluded primaries per band
    duplicates: int  # groups listed under a primary (not counted above)
    excluded: int  # false positives
    assessed: int  # finding groups assessed
    capped: bool  # MAX_GROUPS reached: the oldest groups were not assessed
    items: list[PrioritisedFinding]  # open breached and due-soon items, the most overdue first
    generated_at: datetime


async def summary(claims: SessionClaims, redis: Redis | None, locale: str) -> SlaSummary:
    now = datetime.now(UTC)
    rows, result = await _assessed(claims, redis, now)
    counts = {s: dict.fromkeys(engine.BANDS, 0) for s in sla.SLA_STATUSES}
    by_band = dict.fromkeys(engine.BANDS, 0)
    duplicates = excluded = 0
    urgent: list[_Row] = []
    for r in rows:
        a = result[r.facts.fingerprint]
        if a.excluded:
            excluded += 1
            continue
        if a.duplicate_of is not None:
            duplicates += 1
            continue
        if a.band is not None:
            counts[a.sla.status][a.band] += 1
            if a.sla.status in ("on_track", "due_soon", "breached") and a.sla.resolved_at is None:
                by_band[a.band] += 1
        if a.sla.status in ("breached", "due_soon") and a.sla.resolved_at is None:
            urgent.append(r)
    far = datetime.max.replace(tzinfo=UTC)
    urgent.sort(key=lambda r: (result[r.facts.fingerprint].sla.due_at or far, r.facts.fingerprint))
    return SlaSummary(
        counts=counts,
        by_band=by_band,
        duplicates=duplicates,
        excluded=excluded,
        assessed=len(rows),
        capped=len(rows) >= MAX_GROUPS,
        items=[_view(r, result[r.facts.fingerprint], locale) for r in urgent[:LIST_LIMIT]],
        generated_at=now,
    )


# --------------------------------------------------------------------------------------------
# asset criticality
# --------------------------------------------------------------------------------------------


class AssetView(BaseModel):
    project_id: uuid.UUID
    name: str
    kind: str
    target: str  # the site URL, or owner/repo for a repository project
    owner_email: str | None
    asset_criticality: engine.Criticality


def _asset(p: Project, email: str | None) -> AssetView:
    crit = p.asset_criticality if p.asset_criticality in engine.CRITICALITIES else "medium"
    return AssetView(
        project_id=p.id,
        name=p.name,
        kind=p.kind,
        target=p.repo_full_name if p.kind == "repo" and p.repo_full_name else p.target_url,
        owner_email=email,
        asset_criticality=crit,
    )


async def list_assets(
    claims: SessionClaims, *, criticality: str | None, limit: int, offset: int
) -> list[AssetView]:
    stmt = select(Project, User.email).outerjoin(User, User.id == Project.user_id)
    if criticality:
        stmt = stmt.where(Project.asset_criticality == criticality)
    stmt = stmt.order_by(Project.created_at.desc(), Project.id).limit(limit).offset(offset)
    async with db_session(_ctx(claims)) as session:
        return [_asset(p, email) for p, email in (await session.execute(stmt)).all()]


async def set_criticality(
    claims: SessionClaims, project_id: uuid.UUID, criticality: Literal["low", "medium", "high", "critical"]
) -> AssetView:
    if criticality not in engine.CRITICALITIES:
        raise UnprocessableError("invalid_criticality", "Unknown asset criticality.")
    # The projects policy lets only the owner or the system context write a row (WITH CHECK), so
    # this one column is written in the system context once rbac has allowed the admin
    # (findings.triage). The 0034 guard trigger still limits it to admin/system contexts.
    async with db_session(DbContext.system()) as session:
        project = await session.get(Project, project_id)
        if project is None:
            raise NotFoundError("project_not_found", "Project not found.")
        previous = project.asset_criticality
        project.asset_criticality = criticality
        await session.flush()
        await audit.record(
            session,
            actor=_actor(claims),
            action="project.criticality",
            target=str(project_id),
            metadata={"from": previous, "to": criticality},
        )
        email = await _email(session, project.user_id)
        return _asset(project, email)
