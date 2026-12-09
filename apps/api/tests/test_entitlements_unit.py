"""Plan entitlements (billing/entitlements.py, migration 0046): tier ranks, active checks never
below pro, schedule cadence, and the free passive core naming real passive checks."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from guardhub_api.billing.entitlements import PAID_PLANS, PLAN_KEYS, Entitlement, required_rank
from guardhub_api.findings.contract_gen import ACTIVE_CHECK_IDS, SITE_CHECK_IDS

RANKS = {"free": 0, "starter": 1, "pro": 2, "internal_full": 3}
MIGRATION = Path(__file__).resolve().parents[3] / "ops/migrations/versions/0046_plan_entitlements.py"


def _ent(plan: str, tiers: dict[str, str], freqs: tuple[str, ...] = ("weekly", "daily")) -> Entitlement:
    return Entitlement(plan, RANKS[plan], freqs, RANKS, tiers)


def test_plan_keys_and_what_a_provider_may_set() -> None:
    assert PLAN_KEYS == ("free", "starter", "pro", "internal_full")
    assert PAID_PLANS == ("starter", "pro")  # internal_full is never sold


def test_active_checks_never_fall_below_pro() -> None:
    active = ACTIVE_CHECK_IDS[0]
    assert required_rank(active, "free", RANKS) == RANKS["pro"]
    assert required_rank(active, "internal_full", RANKS) == RANKS["internal_full"]
    assert required_rank("tls_cert", "free", RANKS) == 0


def test_tiers_narrow_per_plan() -> None:
    tiers = {"tls_cert": "free", "js_secrets": "starter", ACTIVE_CHECK_IDS[0]: "free"}
    checks = list(tiers)
    assert _ent("free", tiers).allowed(checks) == ["tls_cert"]
    assert _ent("starter", tiers).allowed(checks) == ["tls_cert", "js_secrets"]
    assert _ent("pro", tiers).allowed(checks) == checks
    assert _ent("internal_full", tiers).allowed(checks) == checks
    assert _ent("internal_full", {}).covers("new_module")  # a module without a row: starter tier
    assert not _ent("free", {}).covers("new_module")


def test_schedule_cadence() -> None:
    free = _ent("free", {}, ("weekly",))
    assert free.frequency("daily") == "weekly"  # runs weekly; the stored choice is kept
    assert free.frequency("weekly") == "weekly" and free.frequency("off") == "off"
    assert _ent("pro", {}).frequency("daily") == "daily"


def test_the_free_core_names_real_passive_checks() -> None:
    spec = importlib.util.spec_from_file_location("m0046", MIGRATION)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    core = set(module.FREE_CORE)
    assert core <= set(SITE_CHECK_IDS)
    assert not core & set(ACTIVE_CHECK_IDS)
