"""Priority score (0-100) and band (P1-P4) of one finding group, from explicit factors.

Pure and deterministic: the same `RiskInput` always gives the same `RiskResult`, and nothing here
reads the clock, the database or the network. Each factor returns (name, value, points, reason),
so the admin console can show exactly why a finding got its priority.

The weights live in ONE place (the constants below) and are documented, with worked examples, in
docs/admin/risk-policy-sla.md. They are code, not configuration: changing them is a reviewed
change. This is the admin's prioritisation only; it never changes the severity or the 0-100
security score customers see (findings/scoring.py).
"""

from __future__ import annotations

from typing import Final, Literal

from pydantic import BaseModel, ConfigDict

Band = Literal["P1", "P2", "P3", "P4"]
BANDS: Final[tuple[Band, ...]] = ("P1", "P2", "P3", "P4")
Criticality = Literal["low", "medium", "high", "critical"]
CRITICALITIES: Final[tuple[Criticality, ...]] = ("low", "medium", "high", "critical")
Verification = Literal["active_proof", "evidence", "indicative"]
Exposure = Literal["internet", "repository"]
Triage = Literal["new", "verified", "accepted", "false_positive", "resolved"]
Severity = Literal["critical", "high", "medium", "low", "info"]

# ---- the weights table (docs/admin/risk-policy-sla.md "Weights") ----

# CVSS-equivalent when the taxonomy has no indicative CVSS score for the finding kind.
SEVERITY_CVSS: Final[dict[str, float]] = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.0,
    "low": 2.5,
    "info": 0.0,
}
CVSS_POINTS_PER_UNIT: Final = 5  # CVSS 0.0-10.0 -> 0-50 points
CRITICALITY_POINTS: Final[dict[str, int]] = {"low": -10, "medium": 0, "high": 8, "critical": 15}
VERIFICATION_POINTS: Final[dict[str, int]] = {"active_proof": 15, "evidence": 5, "indicative": 0}
EXPOSURE_POINTS: Final[dict[str, int]] = {"internet": 10, "repository": 0}
KEV_POINTS: Final = 20
RANSOMWARE_POINTS: Final = 5
# EPSS percentile (0-1) at least -> points; the first matching row wins.
EPSS_STEPS: Final[tuple[tuple[float, int], ...]] = ((0.95, 10), (0.80, 6), (0.50, 3))
ACCEPTED_RISK_POINTS: Final = -25
# Band thresholds on the final score: at least -> band; below the last one is P4.
BAND_THRESHOLDS: Final[tuple[tuple[Band, int], ...]] = (("P1", 70), ("P2", 50), ("P3", 35))


class Factor(BaseModel):
    """One reason for the score. `value` is a machine-readable code (the UI translates it);
    `reason` is the same in English for the API, the audit trail and the docs."""

    model_config = ConfigDict(frozen=True)

    name: Literal["cvss", "asset_criticality", "verification", "exposure", "threat", "triage"]
    value: str
    points: int
    reason: str
    params: dict[str, str] = {}


class RiskInput(BaseModel):
    model_config = ConfigDict(frozen=True)

    severity: Severity
    cvss_score: float | None = None  # the taxonomy's indicative CVSS v3.1 base score
    criticality: Criticality = "medium"
    verification: Verification = "indicative"
    exposure: Exposure = "internet"
    kev: bool = False
    ransomware: bool = False
    epss_percentile: float | None = None
    triage: Triage = "new"
    reopened: bool = False  # an accepted risk whose acceptance expired (policy.py)
    accepted_days: int | None = None  # how long ago it was accepted, when reopened


class RiskResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    score: int  # 0-100
    band: Band | None  # None: excluded (false positive)
    excluded: bool
    factors: tuple[Factor, ...]


def band_for(score: int) -> Band:
    for band, minimum in BAND_THRESHOLDS:
        if score >= minimum:
            return band
    return "P4"


def band_rank(band: Band) -> int:
    """0 for P1 (most urgent) ... 3 for P4."""
    return BANDS.index(band)


def cvss_points(cvss: float) -> int:
    """CVSS x 5, rounded half up on the one-decimal score (9.1 -> 46): no float surprises."""
    tenths = round(min(10.0, max(0.0, cvss)) * 10)
    return (tenths * CVSS_POINTS_PER_UNIT + 5) // 10


def _cvss(inp: RiskInput) -> Factor:
    if inp.cvss_score is not None:
        pts = cvss_points(inp.cvss_score)
        return Factor(
            name="cvss",
            value="indicative",
            points=pts,
            reason=f"Indicative CVSS v3.1 base score {inp.cvss_score:.1f} x {CVSS_POINTS_PER_UNIT} = {pts}.",
            params={"cvss": f"{inp.cvss_score:.1f}"},
        )
    equiv = SEVERITY_CVSS[inp.severity]
    pts = cvss_points(equiv)
    return Factor(
        name="cvss",
        value="severity",
        points=pts,
        reason=(
            f"No CVSS for this finding kind: GuardHub severity '{inp.severity}' counts as CVSS "
            f"{equiv:.1f} x {CVSS_POINTS_PER_UNIT} = {pts}."
        ),
        params={"cvss": f"{equiv:.1f}", "severity": inp.severity},
    )


def _criticality(inp: RiskInput) -> Factor:
    pts = CRITICALITY_POINTS[inp.criticality]
    return Factor(
        name="asset_criticality",
        value=inp.criticality,
        points=pts,
        reason=f"Asset criticality '{inp.criticality}' (set by an admin; default medium): {pts:+d}.",
    )


_VERIFICATION_REASON: Final[dict[str, str]] = {
    "active_proof": "Confirmed by an active proof (the exploit condition was demonstrated)",
    "evidence": "Passive finding backed by captured evidence",
    "indicative": "Indicative only: no captured evidence",
}


def _verification(inp: RiskInput) -> Factor:
    pts = VERIFICATION_POINTS[inp.verification]
    return Factor(
        name="verification",
        value=inp.verification,
        points=pts,
        reason=f"{_VERIFICATION_REASON[inp.verification]}: {pts:+d}.",
    )


def _exposure(inp: RiskInput) -> Factor:
    pts = EXPOSURE_POINTS[inp.exposure]
    reason = (
        "Public web target: reachable from the internet"
        if inp.exposure == "internet"
        else "Repository or dependency finding: not directly exposed"
    )
    return Factor(name="exposure", value=inp.exposure, points=pts, reason=f"{reason}: {pts:+d}.")


def _epss_points(percentile: float | None) -> int:
    if percentile is None:
        return 0
    for minimum, pts in EPSS_STEPS:
        if percentile >= minimum:
            return pts
    return 0


def _threat(inp: RiskInput) -> list[Factor]:
    out: list[Factor] = []
    if inp.kev:
        out.append(
            Factor(
                name="threat",
                value="kev",
                points=KEV_POINTS,
                reason=f"Listed in CISA Known Exploited Vulnerabilities (KEV): +{KEV_POINTS}.",
            )
        )
    if inp.ransomware:
        out.append(
            Factor(
                name="threat",
                value="ransomware",
                points=RANSOMWARE_POINTS,
                reason=f"CISA: known use in ransomware campaigns: +{RANSOMWARE_POINTS}.",
            )
        )
    if inp.epss_percentile is not None:
        pts = _epss_points(inp.epss_percentile)
        pct = f"{inp.epss_percentile:.2f}"
        out.append(
            Factor(
                name="threat",
                value="epss",
                points=pts,
                reason=f"FIRST EPSS percentile {pct}: {pts:+d}.",
                params={"percentile": pct},
            )
        )
    if not out:
        out.append(
            Factor(
                name="threat",
                value="none",
                points=0,
                reason="No threat intelligence for this finding (no CVE, or not in KEV/EPSS): +0.",
            )
        )
    return out


def _triage(inp: RiskInput) -> Factor:
    if inp.reopened:
        days = str(inp.accepted_days if inp.accepted_days is not None else 0)
        return Factor(
            name="triage",
            value="reopened",
            points=0,
            reason=f"Accepted risk expired after {days} days (policy): re-opened, scored like a new finding.",
            params={"days": days},
        )
    if inp.triage == "false_positive":
        return Factor(
            name="triage",
            value="false_positive",
            points=0,
            reason="Marked false positive by an admin: excluded from prioritisation and SLA.",
        )
    if inp.triage == "accepted":
        return Factor(
            name="triage",
            value="accepted",
            points=ACCEPTED_RISK_POINTS,
            reason=f"Risk accepted by an admin: shown but deprioritised ({ACCEPTED_RISK_POINTS:+d}).",
        )
    reason = {
        "new": "Not triaged yet: +0.",
        "verified": "Verified by an admin: +0.",
        "resolved": "Resolved by an admin: kept for the SLA record, +0.",
    }[inp.triage]
    return Factor(name="triage", value=inp.triage, points=0, reason=reason)


def assess(inp: RiskInput) -> RiskResult:
    """The priority of one finding group. Sum of the factors' points, clamped to 0-100."""
    factors = (
        _cvss(inp),
        _criticality(inp),
        _verification(inp),
        _exposure(inp),
        *_threat(inp),
        _triage(inp),
    )
    if inp.triage == "false_positive" and not inp.reopened:
        return RiskResult(score=0, band=None, excluded=True, factors=factors)
    score = max(0, min(100, sum(f.points for f in factors)))
    return RiskResult(score=score, band=band_for(score), excluded=False, factors=factors)


class WeightRow(BaseModel):
    factor: str
    value: str
    points: str  # "+15", "-10", "CVSS x 5"


def weights_table() -> list[WeightRow]:
    """The weights above as rows (the admin console's 'how the score works' table)."""
    rows = [WeightRow(factor="cvss", value="indicative", points=f"CVSS x {CVSS_POINTS_PER_UNIT}")]
    rows += [
        WeightRow(factor="cvss", value=f"severity:{s}", points=str(cvss_points(c)))
        for s, c in SEVERITY_CVSS.items()
    ]
    rows += [
        WeightRow(factor="asset_criticality", value=k, points=f"{v:+d}")
        for k, v in CRITICALITY_POINTS.items()
    ]
    rows += [
        WeightRow(factor="verification", value=k, points=f"{v:+d}") for k, v in VERIFICATION_POINTS.items()
    ]
    rows += [WeightRow(factor="exposure", value=k, points=f"{v:+d}") for k, v in EXPOSURE_POINTS.items()]
    rows += [
        WeightRow(factor="threat", value="kev", points=f"{KEV_POINTS:+d}"),
        WeightRow(factor="threat", value="ransomware", points=f"{RANSOMWARE_POINTS:+d}"),
    ]
    rows += [WeightRow(factor="threat", value=f"epss>={m:.2f}", points=f"{p:+d}") for m, p in EPSS_STEPS]
    rows.append(WeightRow(factor="triage", value="accepted", points=f"{ACCEPTED_RISK_POINTS:+d}"))
    return rows
