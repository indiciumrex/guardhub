"""Anomaly detection skeleton (docs/admin/anomaly.md): off by default, zero detectors enabled,
deterministic reference detector. Fixture windows below are test data only."""

from __future__ import annotations

import ast
from datetime import date, timedelta
from pathlib import Path

from guardhub_api.anomaly import registry, service
from guardhub_api.anomaly.detector import DayCount, Detector, Window
from guardhub_api.anomaly.reference import MIN_DAY_SCANS, ScanFailureSpike
from guardhub_api.platform.registry import BY_KEY

PKG = Path(__file__).resolve().parents[1] / "guardhub_api" / "anomaly"
D0 = date(2026, 10, 1)


def _window(baseline: list[tuple[int, int]], today: tuple[int, int]) -> Window:
    days = [DayCount(D0 + timedelta(days=i), n, f) for i, (n, f) in enumerate([*baseline, today])]
    return Window(tuple(days))


def test_off_by_default_and_zero_detectors_enabled() -> None:
    assert BY_KEY[service.SETTING_KEY].default() is False
    assert registry.enabled(False, False) == ()
    assert registry.enabled(False, True) == ()  # data alone never switches it on
    assert registry.enabled(True, False) == ()  # the switch alone neither
    assert registry.enabled(True, True) == registry.REGISTERED
    assert all(isinstance(d, Detector) for d in registry.REGISTERED)


def test_state_and_sufficiency() -> None:
    assert service.state_of(False, True) == "off"
    assert service.state_of(True, False) == "insufficient_data"
    assert service.state_of(True, True) == "on"
    assert not service.sufficient(29, 10_000)
    assert not service.sufficient(365, service.MIN_SCANS_30D - 1)
    assert service.sufficient(service.MIN_HISTORY_DAYS, service.MIN_SCANS_30D)


def test_reference_detector_flags_a_spike() -> None:
    base = [(50, 2)] * 28  # 4% failures every day
    signals = ScanFailureSpike().evaluate(_window(base, (40, 12)))  # 30% today
    assert len(signals) == 1
    s = signals[0]
    assert s.detector == "scan_failure_spike" and s.severity == "warn" and s.day == D0 + timedelta(days=28)
    assert s.metrics["baseline"] == 0.04 and s.metrics["rate"] == 0.3
    assert s.metrics["threshold"] == 0.14  # flat baseline: spread 0, so the 10-point minimum jump


def test_reference_detector_stays_quiet() -> None:
    base = [(50, 2)] * 28
    det = ScanFailureSpike()
    assert det.evaluate(_window(base, (40, 5))) == []  # 12.5%: under the threshold
    assert det.evaluate(_window(base, (MIN_DAY_SCANS - 1, MIN_DAY_SCANS - 1))) == []  # too few today
    assert det.evaluate(_window([(0, 0)] * 20 + [(50, 2)] * 8, (40, 30))) == []  # too little baseline
    assert det.evaluate(Window(())) == []
    # a noisy baseline raises the bar (3 sigma)
    noisy = [(50, 0), (50, 20)] * 14  # daily rates 0% and 40%: spread 0.2
    assert det.evaluate(_window(noisy, (40, 30))) == []  # 75% < 20% + 60%


def test_deterministic() -> None:
    w = _window([(50, 2)] * 28, (40, 12))
    assert ScanFailureSpike().evaluate(w) == ScanFailureSpike().evaluate(w)


def test_no_ml_or_randomness_in_the_package() -> None:
    banned = {"random", "numpy", "scipy", "sklearn", "torch", "tensorflow", "pandas", "statsmodels"}
    for f in sorted(PKG.rglob("*.py")):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for n in names:
                assert n.split(".")[0] not in banned, (f.name, n)
