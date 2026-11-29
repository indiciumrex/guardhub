"""Anomaly detection skeleton (§C, docs/admin/anomaly.md): off until there is real traffic.

An interface (detector.py), a registry (registry.py) and one simple deterministic reference
detector (reference.py). No ML libraries, no training, no synthetic data in any production path.
Nothing runs unless the platform setting `flags.anomaly_detection` is on AND GuardHub has enough
real customer traffic (service.py: MIN_HISTORY_DAYS, MIN_SCANS_30D).
"""
