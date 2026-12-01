"""Risk engine, policy engine, SLA and cross-check dedup (docs/admin/risk-policy-sla.md).

Pure functions only: no DB, no Redis, no clock (every `now` is explicit)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from guardhub_api.risk import assess, dedup, engine, policy, sla
from guardhub_api.risk.engine import RiskInput

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
DOC = Path(__file__).resolve().parents[3] / "docs" / "admin" / "risk-policy-sla.md"


def _points(result: engine.RiskResult) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in result.factors:
        out[f"{f.name}:{f.value}"] = f.points
    return out


# ---- engine ----


@pytest.mark.parametrize(
    ("cvss", "points"),
    [(0.0, 0), (2.5, 13), (3.7, 19), (5.3, 27), (7.5, 38), (9.1, 46), (9.8, 49), (10.0, 50), (11.0, 50)],
)
def test_cvss_points_round_half_up(cvss: float, points: int) -> None:
    assert engine.cvss_points(cvss) == points


@pytest.mark.parametrize(
    ("inp", "score", "band", "factors"),
    [
        # worked example 1 in the doc: confirmed SQL injection on a public site
        (
            RiskInput(severity="critical", cvss_score=9.8, verification="active_proof"),
            74,
            "P1",
            {"cvss:indicative": 49, "asset_criticality:medium": 0, "verification:active_proof": 15,
             "exposure:internet": 10, "threat:none": 0, "triage:new": 0},
        ),
        # worked example 2: missing HSTS with evidence
        (
            RiskInput(severity="low", cvss_score=3.7, verification="evidence"),
            34,
            "P4",
            {"cvss:indicative": 19, "verification:evidence": 5, "exposure:internet": 10},
        ),
        # worked example 3: dependency CVE in a repository, KEV + EPSS 0.97 + ransomware
        (
            RiskInput(severity="high", cvss_score=7.3, exposure="repository", kev=True, ransomware=True,
                      epss_percentile=0.97),
            72,
            "P1",
            {"cvss:indicative": 37, "exposure:repository": 0, "threat:kev": 20, "threat:ransomware": 5,
             "threat:epss": 10},
        ),
        # no CVSS: the severity mapping is used
        (RiskInput(severity="medium"), 35, "P3", {"cvss:severity": 25, "exposure:internet": 10}),
        # criticality moves the score both ways
        (RiskInput(severity="medium", criticality="low"), 25, "P4", {"asset_criticality:low": -10}),
        (RiskInput(severity="medium", criticality="critical"), 50, "P2", {"asset_criticality:critical": 15}),
        # EPSS steps
        (RiskInput(severity="medium", epss_percentile=0.85), 41, "P3", {"threat:epss": 6}),
        (RiskInput(severity="medium", epss_percentile=0.5), 38, "P3", {"threat:epss": 3}),
        (RiskInput(severity="medium", epss_percentile=0.49), 35, "P3", {"threat:epss": 0}),
        # accepted risk: shown, deprioritised
        (RiskInput(severity="critical", cvss_score=9.8, triage="accepted"), 34, "P4", {"triage:accepted": -25}),
        # clamped at 0 and 100
        (RiskInput(severity="info", criticality="low", exposure="repository"), 0, "P4", {}),
        (
            RiskInput(severity="critical", cvss_score=10.0, criticality="critical", verification="active_proof",
                      kev=True, ransomware=True, epss_percentile=1.0),
            100,
            "P1",
            {},
        ),
    ],
)  # fmt: skip
def test_engine_table(inp: RiskInput, score: int, band: str, factors: dict[str, int]) -> None:
    result = engine.assess(inp)
    assert (result.score, result.band, result.excluded) == (score, band, False)
    got = _points(result)
    for key, pts in factors.items():
        assert got[key] == pts, key
    # every factor explains itself, and the points shown add up (before clamping)
    assert all(f.reason.strip() for f in result.factors)
    assert max(0, min(100, sum(f.points for f in result.factors))) == result.score


def test_false_positive_is_excluded_with_a_reason() -> None:
    result = engine.assess(RiskInput(severity="critical", cvss_score=9.8, triage="false_positive"))
    assert result.excluded and result.band is None and result.score == 0
    triage = next(f for f in result.factors if f.name == "triage")
    assert triage.value == "false_positive" and "excluded" in triage.reason


def test_engine_is_deterministic_and_explains_every_factor() -> None:
    inp = RiskInput(severity="high", cvss_score=8.2, criticality="high", verification="evidence",
                    kev=True, epss_percentile=0.6)  # fmt: skip
    first = engine.assess(inp)
    assert all(engine.assess(inp) == first for _ in range(20))
    names = [f.name for f in first.factors]
    for name in ("cvss", "asset_criticality", "verification", "exposure", "threat", "triage"):
        assert name in names
    cvss = first.factors[0]
    assert "8.2" in cvss.reason and cvss.params == {"cvss": "8.2"}
    assert any("KEV" in f.reason for f in first.factors)


@pytest.mark.parametrize(("score", "band"), [(100, "P1"), (70, "P1"), (69, "P2"), (50, "P2"), (49, "P3"),
                                             (35, "P3"), (34, "P4"), (0, "P4")])  # fmt: skip
def test_band_thresholds(score: int, band: str) -> None:
    assert engine.band_for(score) == band


def test_weights_table_is_documented() -> None:
    doc = DOC.read_text(encoding="utf-8")
    for row in engine.weights_table():
        assert f"`{row.value}`" in doc, row
    for band, minimum in engine.BAND_THRESHOLDS:
        assert f"{band} | ≥ {minimum}" in doc


# ---- policy ----


def _facts(**kw: object) -> policy.Facts:
    base: dict[str, object] = {
        "check_id": "security_headers",
        "finding_key": "csp_missing",
        "severity": "medium",
    }
    base.update(kw)
    return policy.Facts.model_validate(base)


def _ids(fired: list[policy.FiredRule]) -> list[str]:
    return [f.id for f in fired]


@pytest.mark.parametrize(
    ("facts", "fired"),
    [
        (_facts(), []),
        (_facts(kev=True), ["kev_p1"]),
        (_facts(check_id="repo_secrets", finding_key="aws_access_key"), ["secrets_p1"]),
        (_facts(check_id="repo_secrets", finding_key="test_mode_secret"), []),
        (_facts(check_id="js_secrets", finding_key="test_secret_in_javascript"), []),
        (_facts(check_id="exposed_env", finding_key="env_file_exposed"), ["secrets_p1"]),
        (_facts(severity="high", criticality="critical"), ["critical_asset_high_p1"]),
        (_facts(severity="medium", criticality="critical"), []),
        (_facts(severity="critical", criticality="high"), []),
        (_facts(severity="high", verification="active_proof"), ["confirmed_high_p1"]),
        (_facts(severity="medium", verification="active_proof"), []),
        (_facts(ransomware=True), ["ransomware_sla"]),
        (_facts(epss_percentile=0.95), ["epss_top5_p2"]),
        (_facts(epss_percentile=0.94), []),
        (
            _facts(kev=True, ransomware=True, epss_percentile=0.99),
            ["kev_p1", "ransomware_sla", "epss_top5_p2"],
        ),
    ],
)
def test_default_rules_table(facts: policy.Facts, fired: list[str]) -> None:
    assert _ids(policy.evaluate(policy.DEFAULT_POLICY.rules, facts)) == fired


def test_fired_rules_explain_each_condition() -> None:
    fired = policy.evaluate(policy.DEFAULT_POLICY.rules, _facts(severity="high", criticality="critical"))
    assert fired[0].reasons == (
        "asset criticality critical at least critical: yes",
        "severity high at least high: yes",
    )
    assert fired[0].effect.min_band == "P1"


def test_reopen_rule_only_in_the_first_pass() -> None:
    old = _facts(triage="accepted", accepted_age_days=91)
    assert _ids(policy.evaluate(policy.DEFAULT_POLICY.rules, old, reopen_only=True)) == [
        "accepted_risk_expiry"
    ]
    assert _ids(policy.evaluate(policy.DEFAULT_POLICY.rules, old)) == []
    young = _facts(triage="accepted", accepted_age_days=89)
    assert policy.evaluate(policy.DEFAULT_POLICY.rules, young, reopen_only=True) == []
    fired = policy.evaluate(
        policy.DEFAULT_POLICY.rules, _facts(triage="accepted", accepted_age_days=90), reopen_only=True
    )
    assert fired[0].reasons == ("risk accepted 90 days ago, limit 90 days: yes",)


def test_disabled_rule_never_fires() -> None:
    rules = tuple(
        r.model_copy(update={"enabled": False}) if r.id == "kev_p1" else r
        for r in policy.DEFAULT_POLICY.rules
    )
    assert policy.evaluate(rules, _facts(kev=True)) == []


def test_strongest_band_and_sla_override() -> None:
    fired = policy.evaluate(
        policy.DEFAULT_POLICY.rules, _facts(kev=True, ransomware=True, epss_percentile=0.99)
    )
    assert policy.strongest_band("P4", fired) == "P1"
    assert policy.strongest_band("P1", []) == "P1"
    assert policy.sla_override(fired) == 3
    assert policy.flags(fired) == ["escalate"]
    p2 = policy.evaluate(policy.DEFAULT_POLICY.rules, _facts(epss_percentile=0.99))
    assert (
        policy.strongest_band("P3", p2) == "P2" and policy.strongest_band("P1", p2) == "P1"
    )  # never lowered


@pytest.mark.parametrize(
    "bad",
    [
        {"id": "x", "conditions": [{"kind": "kev_listed"}], "effect": {"min_band": "P1"}},  # id too short
        {"id": "Bad-Id", "conditions": [{"kind": "kev_listed"}], "effect": {"min_band": "P1"}},
        {"id": "r1", "conditions": [], "effect": {"min_band": "P1"}},
        {"id": "r1", "conditions": [{"kind": "kev_listed"}], "effect": {}},
        {"id": "r1", "conditions": [{"kind": "python_eval", "value": "1"}], "effect": {"min_band": "P1"}},
        {"id": "r1", "conditions": [{"kind": "kev_listed", "value": "x"}], "effect": {"min_band": "P1"}},
        {"id": "r1", "conditions": [{"kind": "severity_at_least", "value": "huge"}], "effect": {"min_band": "P1"}},
        {"id": "r1", "conditions": [{"kind": "epss_percentile_at_least", "value": "1.5"}], "effect": {"min_band": "P1"}},
        {"id": "r1", "conditions": [{"kind": "epss_percentile_at_least", "value": "__import__('os')"}],
         "effect": {"min_band": "P1"}},
        {"id": "r1", "conditions": [{"kind": "asset_criticality_at_least", "value": "max"}], "effect": {"min_band": "P1"}},
        {"id": "r1", "conditions": [{"kind": "kev_listed"}], "effect": {"min_band": "P0"}},
        {"id": "r1", "conditions": [{"kind": "kev_listed"}], "effect": {"sla_days": 0}},
        {"id": "r1", "conditions": [{"kind": "kev_listed"}], "effect": {"sla_days": 731}},
        {"id": "r1", "conditions": [{"kind": "kev_listed"}], "effect": {"flag": "delete"}},
        {"id": "r1", "conditions": [{"kind": "kev_listed"}], "effect": {"flag": "reopen"}},
        {"id": "r1", "conditions": [{"kind": "accepted_risk_older_than_days", "value": "30"}],
         "effect": {"min_band": "P1"}},
        {"id": "r1", "conditions": [{"kind": "accepted_risk_older_than_days", "value": "0"}], "effect": {"flag": "reopen"}},
        {"id": "r1", "conditions": [{"kind": "accepted_risk_older_than_days", "value": "30"}],
         "effect": {"flag": "reopen", "sla_days": 3}},
        {"id": "r1", "conditions": [{"kind": "kev_listed"}], "effect": {"min_band": "P1"}, "extra": 1},
        {"id": "r1", "conditions": [{"kind": "kev_listed"}] * 6, "effect": {"min_band": "P1"}},
    ],
)  # fmt: skip
def test_rule_vocabulary_is_closed(bad: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        policy.Rule.model_validate(bad)


def test_policy_config_limits_and_round_trip() -> None:
    rule = {"id": "r1", "conditions": [{"kind": "kev_listed"}], "effect": {"min_band": "P1"}}
    with pytest.raises(ValidationError):
        policy.PolicyConfig.model_validate({"rules": [rule, rule]})  # duplicate ids
    with pytest.raises(ValidationError):
        policy.PolicyConfig.model_validate({"rules": [{**rule, "id": f"r{i}"} for i in range(33)]})
    dumped = policy.DEFAULT_POLICY.model_dump(mode="json")
    assert policy.PolicyConfig.model_validate(dumped) == policy.DEFAULT_POLICY
    epss = policy.Condition(kind="epss_percentile_at_least", value="0.9")
    assert epss.value == "0.90"  # normalised


def test_vocabulary_lists_every_kind() -> None:
    kinds = {c.kind for c in policy.vocabulary()}
    assert kinds == set(policy.CONDITION_KINDS)


# ---- SLA ----

FIRST = NOW - timedelta(days=10)


@pytest.mark.parametrize(
    ("band", "first_seen", "resolved", "override", "status", "days"),
    [
        ("P1", NOW - timedelta(days=1), None, None, "on_track", 7),
        ("P1", NOW - timedelta(days=5, hours=12), None, None, "on_track", 7),  # 1.5 of 7 days left: 21%
        ("P1", NOW - timedelta(days=6), None, None, "due_soon", 7),
        ("P1", NOW - timedelta(days=8), None, None, "breached", 7),
        ("P2", NOW - timedelta(days=10), None, None, "on_track", 30),
        ("P2", NOW - timedelta(days=24), None, None, "due_soon", 30),  # exactly 20% left
        ("P2", NOW - timedelta(days=23), None, None, "on_track", 30),
        ("P3", NOW - timedelta(days=100), None, None, "breached", 90),
        ("P4", NOW - timedelta(days=179), None, None, "due_soon", 180),
        ("P2", FIRST, FIRST + timedelta(days=5), None, "met", 30),
        ("P2", NOW - timedelta(days=40), NOW - timedelta(days=1), None, "breached", 30),  # resolved late
        ("P2", NOW - timedelta(days=4), None, 3, "breached", 3),  # tightened by a policy rule
        ("P1", NOW - timedelta(days=1), None, 30, "on_track", 7),  # an override never loosens
    ],
)  # fmt: skip
def test_sla_table(band: engine.Band, first_seen: datetime, resolved: datetime | None, override: int | None,
                   status: str, days: int) -> None:  # fmt: skip
    r = sla.evaluate(band=band, first_seen=first_seen, now=NOW, targets=sla.DEFAULT_SLA, override_days=override,
                     resolved_at=resolved)  # fmt: skip
    assert (r.status, r.days) == (status, days)
    assert r.due_at == first_seen + timedelta(days=days)
    assert r.started_at == first_seen and r.reason


def test_sla_not_applicable_and_tightened_reason() -> None:
    assert (
        sla.evaluate(band=None, first_seen=FIRST, now=NOW, targets=sla.DEFAULT_SLA).status == "not_applicable"
    )
    r = sla.evaluate(band="P1", first_seen=FIRST, now=NOW, targets=sla.DEFAULT_SLA, applicable=False)
    assert r.status == "not_applicable" and r.due_at is None
    t = sla.evaluate(band="P2", first_seen=NOW, now=NOW, targets=sla.DEFAULT_SLA, override_days=3)
    assert t.override_days == 3 and "tightened by policy from 30" in t.reason


def test_sla_targets_bounds_and_order() -> None:
    assert sla.SlaTargets(P1=1, P2=1, P3=1, P4=1).days("P3") == 1
    for bad in ({"P1": 0}, {"P4": 731}, {"P1": 40}, {"P2": 100}, {"P5": 1}):
        with pytest.raises(ValidationError):
            sla.SlaTargets.model_validate(bad)


# ---- dedup ----


@pytest.mark.parametrize(
    ("location", "target", "normal"),
    [
        ("HTTPS://Example.COM:443/a/?q=1#x", "https://example.com", "https://example.com/a"),
        ("http://example.com:8080", "https://example.com", "http://example.com:8080/"),
        (None, "https://Example.com/", "https://example.com/"),
        ("  src/app.py:12 ", "owner/repo", "src/app.py:12"),
    ],
)
def test_normalise_location(location: str | None, target: str, normal: str) -> None:
    assert dedup.normalise_location(location, target) == normal


def _m(fp: str, check: str, cwe: tuple[str, ...], *, loc: str | None = "https://a.example/", band: str | None = "P3",
       score: int = 40, verification: str = "evidence", key: str = "k", target: str = "https://a.example") -> dedup.Member:  # fmt: skip
    return dedup.Member(fingerprint=fp, check_id=check, finding_key=key, target_url=target, location=loc, cwe=cwe,
                        band=band, score=score, verification=verification)  # type: ignore[arg-type]  # fmt: skip


def test_dedup_groups_cross_check_same_cwe_same_location() -> None:
    members = [
        _m("f1", "security_headers", ("CWE-693",), score=36),
        _m("f2", "header_quality", ("CWE-693",), loc="https://A.example", score=31),
        _m("f3", "security_headers", ("CWE-693",), key="other", score=30),  # same check as the primary
        _m(
            "f4", "header_quality", ("CWE-693",), target="https://b.example", loc="https://b.example/"
        ),  # other target
        _m("f5", "info_leak", ("CWE-200",)),  # other CWE
        _m("f6", "content_signals", ()),  # no CWE: never grouped
        _m("f7", "cookie_depth", ("CWE-693",), band=None),  # false positive: never grouped
    ]
    r = dedup.deduplicate(members)
    assert set(r.duplicates) == {"f1"}
    assert [d.fingerprint for d in r.duplicates["f1"]] == ["f2"]
    assert r.duplicate_of["f2"].fingerprint == "f1"
    reason = r.duplicates["f1"][0].reason
    assert "CWE-693" in reason and "https://a.example/" in reason and "header_quality/k" in reason
    assert r.duplicates["f1"][0].params["primary"] == "security_headers/k"


def test_dedup_primary_order_is_deterministic() -> None:
    a = _m("fa", "security_headers", ("CWE-693",), band="P3", score=40, verification="indicative")
    b = _m("fb", "header_quality", ("CWE-693",), band="P3", score=40, verification="evidence")
    c = _m("fc", "http_hardening", ("CWE-693",), band="P2", score=45)
    for members in ([a, b, c], [c, b, a], [b, c, a]):
        r = dedup.deduplicate(members)
        assert list(r.duplicates) == ["fc"]  # the most urgent band wins
        assert [d.fingerprint for d in r.duplicates["fc"]] == ["fb", "fa"]  # then verification
    tie = dedup.deduplicate(
        [_m("z", "security_headers", ("CWE-693",)), _m("y", "header_quality", ("CWE-693",))]
    )
    assert list(tie.duplicates) == ["y"]  # full tie: the fingerprint decides


# ---- assess (engine + policy + SLA + dedup) ----


def _g(**kw: object) -> assess.GroupFacts:
    base: dict[str, object] = {
        "fingerprint": "fp1", "check_id": "security_headers", "finding_key": "csp_missing", "severity": "medium",
        "first_seen": NOW - timedelta(days=3), "last_seen": NOW, "target_url": "https://a.example",
        "location": "https://a.example/", "has_evidence": True, "cwe": ("CWE-693",), "cvss_score": 4.2,
    }  # fmt: skip
    base.update(kw)
    return assess.GroupFacts.model_validate(base)


def _run(
    *groups: assess.GroupFacts, config: policy.PolicyConfig = policy.DEFAULT_POLICY
) -> dict[str, assess.Assessment]:
    return assess.assess_all(list(groups), config=config, targets=sla.DEFAULT_SLA, now=NOW)


def test_assess_kev_floor_raises_band_and_explains() -> None:
    a = _run(_g(check_id="dependency_vulns", finding_key="vulnerable_dependency", severity="high", cvss_score=7.3,
                kev=True, has_evidence=False, project_kind="repo"))["fp1"]  # fmt: skip
    assert a.exposure == "repository" and a.verification == "indicative"
    assert a.engine_band == "P2" and a.score == 57  # 37 (CVSS 7.3) + 20 (KEV)
    assert a.band == "P1"
    assert [p.id for p in a.policies] == ["kev_p1"] and a.flags == ["escalate"]
    assert a.sla.days == 7 and a.sla.status == "on_track"


def test_assess_active_check_is_active_proof() -> None:
    a = _run(_g(check_id="active_xss", finding_key="reflected_xss", severity="high", cvss_score=6.1))["fp1"]
    assert a.verification == "active_proof" and a.band == "P1"
    assert [p.id for p in a.policies] == ["confirmed_high_p1"]


def test_assess_accepted_risk_is_deprioritised_then_reopens() -> None:
    fresh = _run(
        _g(severity="high", kev=True, triage="accepted", triage_updated_at=NOW - timedelta(days=10))
    )["fp1"]
    assert fresh.policies == [] and fresh.band == "P4" and not fresh.reopened  # policy floors not applied
    assert fresh.sla.status == "not_applicable"
    old = _run(_g(severity="high", kev=True, triage="accepted", triage_updated_at=NOW - timedelta(days=120)))[
        "fp1"
    ]
    assert old.reopened and old.effective_triage == "new"
    assert [p.id for p in old.policies] == ["accepted_risk_expiry", "kev_p1"] and old.band == "P1"
    assert next(f for f in old.factors if f.name == "triage").params == {"days": "120"}
    assert old.sla.status == "on_track" and old.sla.days == 7  # 3 of 7 days used


def test_assess_false_positive_and_resolved() -> None:
    fp = _run(_g(triage="false_positive", kev=True))["fp1"]
    assert fp.excluded and fp.band is None and fp.policies == [] and fp.sla.status == "not_applicable"
    done = _run(_g(triage="resolved", triage_updated_at=NOW - timedelta(days=1)))["fp1"]
    assert done.sla.status == "met"
    fixed = _run(
        _g(latest_status="fixed", first_seen=NOW - timedelta(days=400), last_seen=NOW - timedelta(days=1))
    )
    assert fixed["fp1"].sla.status == "breached" and fixed["fp1"].sla.resolved_at == NOW - timedelta(days=1)


def test_assess_criticality_policy_and_dedup_together() -> None:
    out = _run(
        _g(fingerprint="h1", severity="high", criticality="critical", cvss_score=5.9, check_id="http_hardening",
           cwe=("CWE-942",)),
        _g(fingerprint="h2", check_id="security_headers"),
        _g(fingerprint="h3", check_id="header_quality", cvss_score=3.1),
    )  # fmt: skip
    assert out["h1"].band == "P1" and [p.id for p in out["h1"].policies] == ["critical_asset_high_p1"]
    assert [d.fingerprint for d in out["h2"].duplicates] == ["h3"]
    assert out["h3"].duplicate_of is not None and out["h3"].duplicate_of.fingerprint == "h2"


def test_assess_custom_policy_and_determinism() -> None:
    config = policy.PolicyConfig.model_validate(
        {"rules": [{"id": "internet_medium_p2", "conditions": [{"kind": "internet_exposed"},
                    {"kind": "severity_at_least", "value": "medium"}], "effect": {"min_band": "P2", "sla_days": 14}}],
         "accepted_risk_requires_reason": False}
    )  # fmt: skip
    g = _g()
    first = _run(g, config=config)["fp1"]
    assert first.band == "P2" and first.sla.days == 14
    assert all(_run(g, config=config)["fp1"] == first for _ in range(10))
