"""Engine + policy + SLA + deduplication over finding groups (pure: `now` is an argument).

Order, for each finding group:
1. the 'reopen' policy rules on the stored triage (an accepted risk older than N days re-opens);
2. the risk engine on the effective triage -> score and band;
3. every other enabled rule (skipped for false positives and for accepted risks still in force)
   -> the band raised to the strongest `min_band`, the strictest `sla_days`, flags;
4. the SLA on the final band, from the group's first_seen;
then cross-check deduplication over all groups (dedup.py).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from guardhub_api.findings.contract_gen import ACTIVE_CHECK_IDS, REPO_CHECK_IDS
from guardhub_api.risk import dedup, engine, policy, sla
from guardhub_api.risk.engine import Band, Criticality, Exposure, Factor, Severity, Triage, Verification


class GroupFacts(BaseModel):
    """One finding group (fingerprint) with everything the assessment needs."""

    model_config = ConfigDict(frozen=True)

    fingerprint: str
    check_id: str
    finding_key: str
    severity: Severity
    first_seen: datetime
    last_seen: datetime
    latest_status: str = "open"  # open | fixed | ignored (the finding row in its latest scan)
    target_url: str
    location: str | None = None
    has_evidence: bool = False
    project_id: uuid.UUID | None = None
    project_kind: str | None = None  # site | repo; None for a one-off (anonymous) scan
    criticality: Criticality = "medium"
    triage: Triage = "new"
    triage_updated_at: datetime | None = None
    cwe: tuple[str, ...] = ()
    cvss_score: float | None = None
    kev: bool = False
    ransomware: bool = False
    epss_percentile: float | None = None


class FiredPolicy(BaseModel):
    id: str
    conditions: list[policy.Condition]
    min_band: Band | None
    sla_days: int | None
    flag: str | None
    reasons: list[str]


class DuplicateView(BaseModel):
    fingerprint: str
    check_id: str
    finding_key: str
    reason: str
    params: dict[str, str]


class Assessment(BaseModel):
    score: int
    band: Band | None  # final: the engine's band raised by policy floors; None = excluded
    engine_band: Band | None
    excluded: bool
    factors: list[Factor]
    policies: list[FiredPolicy]
    flags: list[str]
    reopened: bool  # an accepted risk re-opened by a 'reopen' rule
    effective_triage: Triage
    verification: Verification
    exposure: Exposure
    sla: sla.SlaResult
    duplicates: list[DuplicateView] = []
    duplicate_of: DuplicateView | None = None


def verification_of(check_id: str, has_evidence: bool) -> Verification:
    if check_id in ACTIVE_CHECK_IDS:
        return "active_proof"
    return "evidence" if has_evidence else "indicative"


def exposure_of(check_id: str, project_kind: str | None) -> Exposure:
    if check_id in REPO_CHECK_IDS or project_kind == "repo":
        return "repository"
    return "internet"


def _age_days(since: datetime | None, now: datetime) -> int | None:
    if since is None:
        return None
    return max(0, (now - since).days)


def _resolved_at(g: GroupFacts) -> datetime | None:
    if g.triage == "resolved":
        return g.triage_updated_at or g.last_seen
    if g.latest_status == "fixed":
        return g.last_seen
    return None


def _fired_view(f: policy.FiredRule) -> FiredPolicy:
    return FiredPolicy(
        id=f.id,
        conditions=list(f.conditions),
        min_band=f.effect.min_band,
        sla_days=f.effect.sla_days,
        flag=f.effect.flag,
        reasons=list(f.reasons),
    )


def assess_group(
    g: GroupFacts, *, config: policy.PolicyConfig, targets: sla.SlaTargets, now: datetime
) -> Assessment:
    verification = verification_of(g.check_id, g.has_evidence)
    exposure = exposure_of(g.check_id, g.project_kind)
    accepted_age = _age_days(g.triage_updated_at, now) if g.triage == "accepted" else None
    facts = policy.Facts(
        check_id=g.check_id,
        finding_key=g.finding_key,
        severity=g.severity,
        criticality=g.criticality,
        verification=verification,
        exposure=exposure,
        kev=g.kev,
        ransomware=g.ransomware,
        epss_percentile=g.epss_percentile,
        triage=g.triage,
        accepted_age_days=accepted_age,
    )
    reopen = policy.evaluate(config.rules, facts, reopen_only=True)
    reopened = bool(reopen)
    effective: Triage = "new" if reopened else g.triage
    result = engine.assess(
        engine.RiskInput(
            severity=g.severity,
            cvss_score=g.cvss_score,
            criticality=g.criticality,
            verification=verification,
            exposure=exposure,
            kev=g.kev,
            ransomware=g.ransomware,
            epss_percentile=g.epss_percentile,
            triage=g.triage,
            reopened=reopened,
            accepted_days=accepted_age if reopened else None,
        )
    )
    fired: list[policy.FiredRule] = list(reopen)
    band = result.band
    if band is not None and effective != "accepted":
        rest = policy.evaluate(config.rules, facts.model_copy(update={"triage": effective}))
        fired += rest
        band = policy.strongest_band(band, rest)
    applicable = band is not None and effective != "accepted"
    sla_result = sla.evaluate(
        band=band,
        first_seen=g.first_seen,
        now=now,
        targets=targets,
        override_days=policy.sla_override(fired),
        resolved_at=_resolved_at(g),
        applicable=applicable,
    )
    return Assessment(
        score=result.score,
        band=band,
        engine_band=result.band,
        excluded=result.excluded,
        factors=list(result.factors),
        policies=[_fired_view(f) for f in fired],
        flags=policy.flags(fired),
        reopened=reopened,
        effective_triage=effective,
        verification=verification,
        exposure=exposure,
        sla=sla_result,
    )


def _dup_view(d: dedup.Duplicate) -> DuplicateView:
    return DuplicateView(
        fingerprint=d.fingerprint,
        check_id=d.check_id,
        finding_key=d.finding_key,
        reason=d.reason,
        params=d.params,
    )


def assess_all(
    groups: list[GroupFacts], *, config: policy.PolicyConfig, targets: sla.SlaTargets, now: datetime
) -> dict[str, Assessment]:
    out = {g.fingerprint: assess_group(g, config=config, targets=targets, now=now) for g in groups}
    members = [
        dedup.Member(
            fingerprint=g.fingerprint,
            check_id=g.check_id,
            finding_key=g.finding_key,
            target_url=g.target_url,
            location=g.location,
            cwe=g.cwe,
            band=out[g.fingerprint].band,
            score=out[g.fingerprint].score,
            verification=out[g.fingerprint].verification,
        )
        for g in groups
    ]
    result = dedup.deduplicate(members)
    for fp, dups in result.duplicates.items():
        out[fp].duplicates = [_dup_view(d) for d in dups]
    for fp, primary in result.duplicate_of.items():
        out[fp].duplicate_of = _dup_view(primary)
    return out


def priority_order(fingerprint: str, a: Assessment, first_seen: datetime) -> tuple[int, int, float, str]:
    """Most urgent first: band, score (high first), oldest first, then fingerprint."""
    band = engine.BANDS.index(a.band) if a.band else len(engine.BANDS)
    return (band, -a.score, first_seen.timestamp(), fingerprint)
