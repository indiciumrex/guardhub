"""Policy engine: deterministic rules over a finding group's facts, with an explanation.

A rule is `id + conditions (all must hold) + effect + enabled`. Conditions come from a FIXED,
safe vocabulary (`ConditionKind`): each kind is a small Python function written here, and the
admin can only pick a kind and (for some kinds) a value from a closed set or a bounded number.
Nothing an admin types is ever evaluated as code or as an expression.

Effects: raise the band to at least P1-P4 (`min_band`), tighten the SLA to N days (`sla_days`),
and/or set a flag (`escalate`; `reopen` re-opens an accepted risk whose acceptance is older than
N days). The defaults below are used until an admin saves overrides (risk_settings, migration
0034). Evaluation returns which rules fired and why (one English reason per condition).
"""

from __future__ import annotations

import re
from typing import Final, Literal, Self, get_args

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from guardhub_api.risk.engine import (
    BANDS,
    CRITICALITIES,
    Band,
    Criticality,
    Exposure,
    Severity,
    Triage,
    Verification,
)

ConditionKind = Literal[
    "kev_listed",
    "ransomware_linked",
    "epss_percentile_at_least",
    "severity_at_least",
    "asset_criticality_at_least",
    "secret_exposed",
    "active_proof",
    "internet_exposed",
    "accepted_risk_older_than_days",
]
CONDITION_KINDS: Final[tuple[str, ...]] = get_args(ConditionKind)
Flag = Literal["escalate", "reopen"]
FLAGS: Final[tuple[str, ...]] = ("escalate", "reopen")

SEVERITIES: Final[tuple[str, ...]] = ("critical", "high", "medium", "low", "info")  # most severe first
MAX_RULES: Final = 32
MAX_CONDITIONS: Final = 5
MAX_SLA_DAYS: Final = 730
_RULE_ID = re.compile(r"^[a-z][a-z0-9_]{1,47}$")

# Finding kinds that expose a usable secret (check_id, or check_id/finding_key). Test-mode keys
# (repo_secrets/test_mode_secret, js_secrets/test_secret_in_javascript) are deliberately left out.
SECRET_KINDS: Final[frozenset[str]] = frozenset(
    {
        "repo_secrets",
        "js_secrets",
        "exposed_env",
        "baas_config",
        "oidc_config/oidc_private_key_published",
        # exposed_env's secret files, merged into exposed_files (the rest of exposed_files is not a secret)
        "exposed_files/env_file_exposed",
        "exposed_files/git_repository_exposed",
        "exposed_files/cloud_credentials_exposed",
    }
)
SECRET_EXCLUDED: Final[frozenset[str]] = frozenset(
    {"repo_secrets/test_mode_secret", "js_secrets/test_secret_in_javascript"}
)

# Which kinds take a value, and what it may be.
_NO_VALUE: Final = frozenset(
    {"kev_listed", "ransomware_linked", "secret_exposed", "active_proof", "internet_exposed"}
)


class Condition(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: ConditionKind
    value: str | None = Field(default=None, max_length=16)

    @model_validator(mode="after")
    def _check_value(self) -> Self:
        k, v = self.kind, self.value
        if k in _NO_VALUE:
            if v not in (None, ""):
                raise ValueError(f"{k} takes no value")
            object.__setattr__(self, "value", None)
        elif k == "epss_percentile_at_least":
            try:
                f = float(v or "")
            except ValueError:
                raise ValueError("epss_percentile_at_least needs a number 0-1") from None
            if not 0.0 <= f <= 1.0:
                raise ValueError("epss_percentile_at_least needs a number 0-1")
            object.__setattr__(self, "value", f"{f:.2f}")
        elif k == "severity_at_least":
            if v not in SEVERITIES:
                raise ValueError(f"severity_at_least needs one of {SEVERITIES}")
        elif k == "asset_criticality_at_least":
            if v not in CRITICALITIES:
                raise ValueError(f"asset_criticality_at_least needs one of {CRITICALITIES}")
        elif k == "accepted_risk_older_than_days":
            if v is None or not v.isdigit() or not 1 <= int(v) <= 3650:
                raise ValueError("accepted_risk_older_than_days needs whole days 1-3650")
            object.__setattr__(self, "value", str(int(v)))
        return self


class Effect(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    min_band: Band | None = None
    sla_days: int | None = Field(default=None, ge=1, le=MAX_SLA_DAYS)
    flag: Flag | None = None

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if self.min_band is None and self.sla_days is None and self.flag is None:
            raise ValueError("an effect needs min_band, sla_days or flag")
        return self


class Rule(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    conditions: tuple[Condition, ...] = Field(min_length=1, max_length=MAX_CONDITIONS)
    effect: Effect
    enabled: bool = True

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not _RULE_ID.fullmatch(v):
            raise ValueError("rule id: lowercase letters, digits and _, 2-48 characters")
        return v

    @model_validator(mode="after")
    def _reopen_pairing(self) -> Self:
        # "reopen" only makes sense for (and is the only effect allowed with) the accepted-risk age.
        ages = [c for c in self.conditions if c.kind == "accepted_risk_older_than_days"]
        reopen = self.effect.flag == "reopen"
        if reopen and (len(ages) != 1 or len(self.conditions) != 1):
            raise ValueError("flag 'reopen' needs exactly one condition: accepted_risk_older_than_days")
        if ages and not reopen:
            raise ValueError("accepted_risk_older_than_days is only allowed with flag 'reopen'")
        if reopen and (self.effect.min_band or self.effect.sla_days):
            raise ValueError("a 'reopen' rule has no other effect")
        return self

    @property
    def reopens(self) -> bool:
        return self.effect.flag == "reopen"


class PolicyConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    rules: tuple[Rule, ...] = Field(max_length=MAX_RULES)
    accepted_risk_requires_reason: bool = True

    @field_validator("rules")
    @classmethod
    def _unique(cls, rules: tuple[Rule, ...]) -> tuple[Rule, ...]:
        ids = [r.id for r in rules]
        if len(ids) != len(set(ids)):
            raise ValueError("rule ids must be unique")
        return rules


def _c(kind: ConditionKind, value: str | None = None) -> Condition:
    return Condition(kind=kind, value=value)


DEFAULT_POLICY: Final = PolicyConfig(
    rules=(
        Rule(id="kev_p1", conditions=(_c("kev_listed"),), effect=Effect(min_band="P1", flag="escalate")),
        Rule(id="secrets_p1", conditions=(_c("secret_exposed"),), effect=Effect(min_band="P1")),
        Rule(
            id="critical_asset_high_p1",
            conditions=(_c("asset_criticality_at_least", "critical"), _c("severity_at_least", "high")),
            effect=Effect(min_band="P1"),
        ),
        Rule(
            id="confirmed_high_p1",
            conditions=(_c("active_proof"), _c("severity_at_least", "high")),
            effect=Effect(min_band="P1"),
        ),
        Rule(
            id="ransomware_sla",
            conditions=(_c("ransomware_linked"),),
            effect=Effect(sla_days=3, flag="escalate"),
        ),
        Rule(
            id="epss_top5_p2",
            conditions=(_c("epss_percentile_at_least", "0.95"),),
            effect=Effect(min_band="P2"),
        ),
        Rule(
            id="accepted_risk_expiry",
            conditions=(_c("accepted_risk_older_than_days", "90"),),
            effect=Effect(flag="reopen"),
        ),
    ),
    accepted_risk_requires_reason=True,
)


class Facts(BaseModel):
    """What the conditions look at. `accepted_age_days`: whole days since the risk was accepted
    (the caller computes it from an explicit `now`), None unless triage is 'accepted'."""

    model_config = ConfigDict(frozen=True)

    check_id: str
    finding_key: str
    severity: Severity
    criticality: Criticality = "medium"
    verification: Verification = "indicative"
    exposure: Exposure = "internet"
    kev: bool = False
    ransomware: bool = False
    epss_percentile: float | None = None
    triage: Triage = "new"
    accepted_age_days: int | None = None


def is_secret(check_id: str, finding_key: str) -> bool:
    kind = f"{check_id}/{finding_key}"
    return (check_id in SECRET_KINDS or kind in SECRET_KINDS) and kind not in SECRET_EXCLUDED


def _yn(ok: bool) -> str:
    return "yes" if ok else "no"


def _holds(cond: Condition, f: Facts) -> tuple[bool, str]:
    """(holds, English reason). The reason says what was checked and what the fact was."""
    k, v = cond.kind, cond.value
    if k == "kev_listed":
        return f.kev, "listed in CISA KEV" if f.kev else "not in CISA KEV"
    if k == "ransomware_linked":
        return f.ransomware, ("CISA: known ransomware use" if f.ransomware else "no known ransomware use")
    if k == "epss_percentile_at_least":
        need = float(v or "1")
        p = f.epss_percentile
        ok = p is not None and p >= need
        return ok, f"EPSS percentile {'n/a' if p is None else f'{p:.2f}'} >= {need:.2f}: {_yn(ok)}"
    if k == "severity_at_least":
        ok = SEVERITIES.index(f.severity) <= SEVERITIES.index(v or "info")
        return ok, f"severity {f.severity} at least {v}: {_yn(ok)}"
    if k == "asset_criticality_at_least":
        ok = CRITICALITIES.index(f.criticality) >= CRITICALITIES.index(v or "critical")
        return ok, f"asset criticality {f.criticality} at least {v}: {_yn(ok)}"
    if k == "secret_exposed":
        ok = is_secret(f.check_id, f.finding_key)
        return ok, f"{f.check_id}/{f.finding_key} {'exposes' if ok else 'does not expose'} a secret"
    if k == "active_proof":
        ok = f.verification == "active_proof"
        return ok, "confirmed by an active proof" if ok else "not confirmed by an active proof"
    if k == "internet_exposed":
        ok = f.exposure == "internet"
        return ok, "public web target" if ok else "not directly exposed (repository)"
    # accepted_risk_older_than_days
    need_days = int(v or "0")
    age = f.accepted_age_days
    ok = f.triage == "accepted" and age is not None and age >= need_days
    if f.triage != "accepted":
        return False, "not an accepted risk"
    return ok, f"risk accepted {age} days ago, limit {need_days} days: {_yn(ok)}"


class FiredRule(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    conditions: tuple[Condition, ...]
    effect: Effect
    reasons: tuple[str, ...]


def evaluate(rules: tuple[Rule, ...], facts: Facts, *, reopen_only: bool = False) -> list[FiredRule]:
    """The enabled rules whose conditions all hold, in rule order, with one reason per condition.

    reopen_only=True evaluates only the 'reopen' rules (the first pass, before scoring); False
    evaluates every other rule (the second pass, after an accepted risk was re-opened or not)."""
    fired: list[FiredRule] = []
    for rule in rules:
        if not rule.enabled or rule.reopens != reopen_only:
            continue
        results = [_holds(c, facts) for c in rule.conditions]
        if all(ok for ok, _ in results):
            fired.append(
                FiredRule(
                    id=rule.id,
                    conditions=rule.conditions,
                    effect=rule.effect,
                    reasons=tuple(r for _, r in results),
                )
            )
    return fired


def strongest_band(band: Band, fired: list[FiredRule]) -> Band:
    """The band raised to the most urgent `min_band` among the fired rules (never lowered)."""
    best = BANDS.index(band)
    for rule in fired:
        if rule.effect.min_band is not None:
            best = min(best, BANDS.index(rule.effect.min_band))
    return BANDS[best]


def sla_override(fired: list[FiredRule]) -> int | None:
    """The strictest `sla_days` among the fired rules, or None."""
    days = [r.effect.sla_days for r in fired if r.effect.sla_days is not None]
    return min(days) if days else None


def flags(fired: list[FiredRule]) -> list[str]:
    return sorted({r.effect.flag for r in fired if r.effect.flag is not None})


class ConditionSpec(BaseModel):
    kind: str
    value_type: Literal["none", "number", "choice"]
    choices: list[str] = []
    minimum: float | None = None
    maximum: float | None = None


def vocabulary() -> list[ConditionSpec]:
    """The fixed vocabulary, for the admin console's rule editor."""
    out: list[ConditionSpec] = []
    for kind in CONDITION_KINDS:
        if kind in _NO_VALUE:
            out.append(ConditionSpec(kind=kind, value_type="none"))
        elif kind == "epss_percentile_at_least":
            out.append(ConditionSpec(kind=kind, value_type="number", minimum=0, maximum=1))
        elif kind == "severity_at_least":
            out.append(ConditionSpec(kind=kind, value_type="choice", choices=list(SEVERITIES)))
        elif kind == "asset_criticality_at_least":
            out.append(ConditionSpec(kind=kind, value_type="choice", choices=list(CRITICALITIES)))
        else:
            out.append(ConditionSpec(kind=kind, value_type="number", minimum=1, maximum=3650))
    return out
