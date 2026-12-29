"""The consolidation rule (check-ids.json "retired_into"): a check merged into another never runs
again, keeps its history, and a scan from before the merge diffs cleanly against one after it."""

from __future__ import annotations

import hashlib
import uuid

from guardhub_api.db.models import Finding, Scan
from guardhub_api.findings import taxonomy
from guardhub_api.findings.contract_gen import (
    CHECK_FINDING_KEYS,
    FINDING_OWNERS,
    RETIRED_CHECKS,
    SITE_CHECK_IDS,
)
from guardhub_api.modules import registry
from guardhub_api.risk import policy
from guardhub_api.scans import compare
from guardhub_api.scans.diff import compute_diff


def _fp(check: str, key: str, loc: str) -> str:
    return hashlib.sha256(f"{check}|{key}|{loc}".encode()).hexdigest()


def _scan(checks: list[str], failed: list[str] | None = None) -> Scan:
    return Scan(id=uuid.uuid4(), target_url="https://a.test", checks=checks, failed_checks=failed or [])


def _finding(scan: Scan, check: str, key: str, fp: str) -> Finding:
    return Finding(
        scan_id=scan.id, check_id=check, finding_key=key, severity="critical", fingerprint=fp, params={}
    )


def test_every_retired_check_hands_every_key_over() -> None:
    assert RETIRED_CHECKS == {
        "exposed_env": "exposed_files",
        "default_creds": "open_admin",
        "compute_console": "open_admin",
        "http_hardening": "header_quality",
    }
    for retired, into in RETIRED_CHECKS.items():
        for key, sev in CHECK_FINDING_KEYS[retired].items():
            assert CHECK_FINDING_KEYS[into][key] == sev  # same key, same severity
            assert FINDING_OWNERS[retired][key] == into
            assert taxonomy.classify(into, key) == taxonomy.classify(retired, key)
        assert retired in SITE_CHECK_IDS  # still in the catalogue: its history keeps rendering
        assert registry.blocked_reason(retired) == "module_retired"


def test_a_retired_check_is_never_selected_nor_switched_on() -> None:
    assert registry.blocked_reason("exposed_env") == "module_retired"
    assert registry.blocked_reason("exposed_files") != "module_retired"


def test_a_scan_before_the_merge_diffs_cleanly_against_one_after_it() -> None:
    loc = "https://a.test/.env"
    fp = _fp("exposed_env", "env_file_exposed", loc)  # the scanner keeps the retired check's fingerprint
    before = _scan(["exposed_env", "exposed_files", "security_headers"])
    after = _scan(["exposed_files", "security_headers"])
    b = compare.snapshot(before, [_finding(before, "exposed_env", "env_file_exposed", fp)])
    a = compare.snapshot(after, [_finding(after, "exposed_files", "env_file_exposed", fp)])
    d = compute_diff(a, b, frozenset({fp}))
    assert not d.new and not d.regressed and not d.fixed
    assert d.unchanged_count == 1
    assert "exposed_env" not in d.skipped_checks and "exposed_files" in d.compared_checks
    # and when it is really gone, it is fixed, not silently dropped
    gone = compute_diff(compare.snapshot(after, []), b)
    assert [f.fingerprint for f in gone.fixed] == [fp]


def test_a_half_that_failed_before_the_merge_is_not_compared() -> None:
    fp = _fp("exposed_env", "env_file_exposed", "https://a.test/.env")
    before = _scan(["exposed_env", "exposed_files"], failed=["exposed_env"])
    after = _scan(["exposed_files"])
    d = compute_diff(
        compare.snapshot(after, [_finding(after, "exposed_files", "env_file_exposed", fp)]),
        compare.snapshot(before, []),
    )
    assert not d.new and not d.fixed  # exposed_env did not run in the base: never "new"
    assert "exposed_files" in d.skipped_checks


def test_merged_keys_keep_their_taxonomy_and_secret_kind() -> None:
    for key in CHECK_FINDING_KEYS["exposed_env"]:
        assert taxonomy.classify("exposed_files", key) == taxonomy.classify("exposed_env", key)
        assert policy.is_secret("exposed_files", key) and policy.is_secret("exposed_env", key)
    assert not policy.is_secret(
        "exposed_files", "ds_store_exposed"
    )  # the rest of exposed_files is not a secret
