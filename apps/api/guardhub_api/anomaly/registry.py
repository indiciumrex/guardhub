"""The detector registry. Registered is not enabled: a registered detector runs only when the
platform setting `flags.anomaly_detection` is on (default off) AND the data-sufficiency
threshold is met (service.py). With the defaults, zero detectors are enabled in production.
"""

from __future__ import annotations

from guardhub_api.anomaly.detector import Detector
from guardhub_api.anomaly.reference import ScanFailureSpike

REGISTERED: tuple[Detector, ...] = (ScanFailureSpike(),)


def enabled(setting_on: bool, sufficient: bool) -> tuple[Detector, ...]:
    """The detectors that may run now: none unless the switch is on and real traffic suffices."""
    return REGISTERED if setting_on and sufficient else ()
