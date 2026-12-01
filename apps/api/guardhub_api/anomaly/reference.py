"""The reference detector: a scan failure-rate spike against the trailing baseline.

Deterministic arithmetic only. For the evaluated day (the window's last day):
- needs at least MIN_DAY_SCANS finished scans that day and BASELINE_MIN_DAYS baseline days that
  had scans, else no signal (too little data to say anything);
- baseline rate = failed / finished over the baseline days (pooled), spread = population standard
  deviation of the baseline days' daily rates;
- signal when today's rate > baseline rate + max(MIN_JUMP, SIGMAS x spread).
"""

from __future__ import annotations

import math

from guardhub_api.anomaly.detector import Input, Signal, Window

MIN_DAY_SCANS = 20
BASELINE_MIN_DAYS = 14
MIN_JUMP = 0.10  # at least 10 percentage points above the baseline
SIGMAS = 3.0


class ScanFailureSpike:
    name = "scan_failure_spike"
    inputs: tuple[Input, ...] = ("scans.daily_finished", "scans.daily_failed")

    def evaluate(self, window: Window) -> list[Signal]:
        today = window.current
        if today is None or today.finished < MIN_DAY_SCANS:
            return []
        base_days = [d for d in window.baseline if d.finished > 0]
        if len(base_days) < BASELINE_MIN_DAYS:
            return []
        finished = sum(d.finished for d in base_days)
        baseline = sum(d.failed for d in base_days) / finished
        rates = [d.failed / d.finished for d in base_days]
        mean = sum(rates) / len(rates)
        spread = math.sqrt(sum((r - mean) ** 2 for r in rates) / len(rates))
        threshold = baseline + max(MIN_JUMP, SIGMAS * spread)
        rate = today.failed / today.finished
        if rate <= threshold:
            return []
        return [
            Signal(
                detector=self.name,
                kind="scan_failure_spike",
                severity="warn",
                day=today.day,
                metrics={
                    "rate": round(rate, 4),
                    "baseline": round(baseline, 4),
                    "threshold": round(threshold, 4),
                    "finished": float(today.finished),
                    "failed": float(today.failed),
                },
            )
        ]
