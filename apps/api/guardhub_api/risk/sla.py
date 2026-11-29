"""SLA: the time allowed to resolve a finding group, by priority band.

- Due time per band: defaults P1 7 days, P2 30, P3 90, P4 180 (admin-editable, risk_settings);
  a fired policy rule with `sla_days` tightens it (the strictest wins, never loosens).
- The clock starts at the group's first_seen (the first scan that reported the fingerprint).
- Status: `met` (resolved on or before the due time), `breached` (past due, or resolved late),
  `due_soon` (open, at most 20% of the window left), `on_track` (open, more left), and
  `not_applicable` (false positive, or a risk accepted and not expired: no fix is expected).

Pure: the caller passes `now`; the same inputs always give the same status.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from guardhub_api.risk.engine import Band

SlaStatus = Literal["on_track", "due_soon", "breached", "met", "not_applicable"]
SLA_STATUSES: Final[tuple[SlaStatus, ...]] = ("breached", "due_soon", "on_track", "met", "not_applicable")
DUE_SOON_FRACTION: Final = 0.2  # due soon when at most this share of the window is left
MAX_DAYS: Final = 730


class SlaTargets(BaseModel):
    """Days allowed per band. P1 is never looser than P2, and so on down."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    P1: int = Field(default=7, ge=1, le=MAX_DAYS)
    P2: int = Field(default=30, ge=1, le=MAX_DAYS)
    P3: int = Field(default=90, ge=1, le=MAX_DAYS)
    P4: int = Field(default=180, ge=1, le=MAX_DAYS)

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if not self.P1 <= self.P2 <= self.P3 <= self.P4:
            raise ValueError("SLA days must not decrease from P1 to P4")
        return self

    def days(self, band: Band) -> int:
        return int(getattr(self, band))


DEFAULT_SLA: Final = SlaTargets()


class SlaResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    status: SlaStatus
    band: Band | None
    days: int | None
    started_at: datetime
    due_at: datetime | None
    resolved_at: datetime | None
    override_days: int | None  # set when a policy rule tightened the band's target
    reason: str


def evaluate(
    *,
    band: Band | None,
    first_seen: datetime,
    now: datetime,
    targets: SlaTargets,
    override_days: int | None = None,
    resolved_at: datetime | None = None,
    applicable: bool = True,
) -> SlaResult:
    if band is None or not applicable:
        return SlaResult(
            status="not_applicable",
            band=band,
            days=None,
            started_at=first_seen,
            due_at=None,
            resolved_at=resolved_at,
            override_days=None,
            reason="No SLA: excluded (false positive) or an accepted risk that has not expired.",
        )
    base = targets.days(band)
    days = min(base, override_days) if override_days is not None else base
    tightened = override_days if override_days is not None and override_days < base else None
    due = first_seen + timedelta(days=days)
    source = f"{days} days ({band}" + (f", tightened by policy from {base}" if tightened else "") + ")"
    if resolved_at is not None:
        if resolved_at <= due:
            status: SlaStatus = "met"
            why = f"Resolved before the due time: {source} from first seen."
        else:
            status = "breached"
            why = f"Resolved after the due time: {source} from first seen."
    elif now > due:
        status = "breached"
        why = f"Past due: {source} from first seen."
    elif (due - now) <= timedelta(days=days) * DUE_SOON_FRACTION:
        status = "due_soon"
        why = f"At most {int(DUE_SOON_FRACTION * 100)}% of the window left: {source} from first seen."
    else:
        status = "on_track"
        why = f"Within the window: {source} from first seen."
    return SlaResult(
        status=status,
        band=band,
        days=days,
        started_at=first_seen,
        due_at=due,
        resolved_at=resolved_at,
        override_days=tightened,
        reason=why,
    )
