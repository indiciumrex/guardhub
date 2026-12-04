"""Active-scan coverage ingest helper (presentation data, never a security signal)."""

from __future__ import annotations

from guardhub_api.scans.ingest import active_coverage


def test_active_coverage_keeps_well_formed_payload() -> None:
    raw = {"pages_crawled": 5, "points_tested": 9, "requests": 30, "active_checks": ["active_xss"]}
    assert active_coverage(raw) == raw


def test_active_coverage_is_none_when_absent_or_malformed() -> None:
    assert active_coverage(None) is None  # passive/repo scans send no coverage
    assert active_coverage("nonsense") is None
    assert active_coverage({"pages_crawled": 5}) is None  # missing required fields → not stored
