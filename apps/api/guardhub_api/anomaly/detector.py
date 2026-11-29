"""The detector interface: a name, the inputs it reads, and evaluate(window) -> signals.

A detector is a pure function of the window: no I/O, no randomness, no clock, no learned state.
The same window always gives the same signals, and every signal carries the numbers behind it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import Literal, Protocol, runtime_checkable

# The inputs a window can carry. A detector lists the ones it reads (shown on the status page).
Input = Literal["scans.daily_finished", "scans.daily_failed"]


@dataclass(frozen=True, slots=True)
class DayCount:
    """One UTC day of real traffic: finished scans and, of those, failed ones (timeouts included;
    cancelled scans are neither)."""

    day: date
    finished: int
    failed: int

    @property
    def failure_rate(self) -> float | None:
        return self.failed / self.finished if self.finished else None


@dataclass(frozen=True, slots=True)
class Window:
    """Consecutive UTC days, oldest first; the last one is the day being evaluated."""

    days: tuple[DayCount, ...]

    @property
    def current(self) -> DayCount | None:
        return self.days[-1] if self.days else None

    @property
    def baseline(self) -> tuple[DayCount, ...]:
        return self.days[:-1]


@dataclass(frozen=True, slots=True)
class Signal:
    detector: str
    kind: str  # an i18n key suffix, e.g. "scan_failure_spike"
    severity: Literal["info", "warn"]
    day: date
    metrics: dict[str, float] = field(default_factory=dict)


@runtime_checkable
class Detector(Protocol):
    name: str
    inputs: tuple[Input, ...]

    def evaluate(self, window: Window) -> list[Signal]: ...
