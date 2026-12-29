"""Per-customer module overrides and custom limits (docs/admin/tenants.md, migration 0032).

A tenant is one customer account (users.role = 'user'). These rules are read where the decisions
are made: `scans/service.py` (which modules a scan runs) and `billing/service.py` (plan limits).

Module overrides:
- OFF removes a module from this customer's scans, whatever the global switch says.
- ON adds a module that is switched off globally, but ONLY when it passes its accuracy gate
  (`accuracy.may_enable`, the same rule as the global switch) and is not in maintenance.
- An `active_*` module can never be overridden, neither on nor off: customer active testing is
  a separate go-live gate (ADR-0008) with its own locks, and an override must never open it. The
  database refuses an ON row for an `active_*` key as well (CHECK in migration 0032).

Custom limits: NULL keeps the plan's value; a number replaces it (0 means "none allowed").
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass

from sqlalchemy import select

from guardhub_api.db.models import Module, TenantLimits, TenantModuleOverride
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.findings.contract_gen import ACTIVE_CHECK_IDS, CHECK_IDS, RETIRED_CHECKS
from guardhub_api.modules import accuracy

LIMIT_FIELDS: tuple[str, ...] = ("max_sites", "scans_per_day", "concurrent_scans")


def is_active_module(key: str) -> bool:
    return key in ACTIVE_CHECK_IDS or key.startswith("active_")


def override_refusal(key: str, enabled: bool) -> str | None:
    """Why this override may not be stored (None: it may). Off is always allowed except for an
    active module; on also needs the module's accuracy gate."""
    if is_active_module(key):
        return "override_active_module"
    if enabled and key in RETIRED_CHECKS:
        return "override_module_retired"
    if enabled and key in CHECK_IDS and not accuracy.may_enable(key):
        return "override_gate_not_met"
    return None


def apply_overrides(
    ordered_ids: Iterable[str],
    selected: Iterable[str],
    overrides: Mapping[str, bool],
    eligible_on: Callable[[str], bool],
) -> list[str]:
    """The checks one customer's scan runs, in the catalogue order.

    `selected`: what the global switches and the plan already chose. An OFF override removes a
    check; an ON override adds one only when `eligible_on` (gate + maintenance) holds now and it
    is never an active module, whatever is stored."""
    chosen = set(selected)
    out: list[str] = []
    for cid in ordered_ids:
        if cid in RETIRED_CHECKS:  # merged into another check: never runs, whatever is stored
            continue
        if is_active_module(cid):
            if cid in chosen:  # never touched by an override, either way
                out.append(cid)
            continue
        wanted = overrides.get(cid)
        if wanted is False:
            continue
        if cid in chosen or (wanted is True and eligible_on(cid)):
            out.append(cid)
    return out


@dataclass(frozen=True, slots=True)
class CustomLimits:
    max_sites: int | None = None
    scans_per_day: int | None = None
    concurrent_scans: int | None = None

    def merge(self, *, max_sites: int, scans_per_day: int, concurrent_scans: int) -> tuple[int, int, int]:
        """(sites, scans per day, concurrent scans): the custom value where set, else the plan's."""
        return (
            max_sites if self.max_sites is None else self.max_sites,
            scans_per_day if self.scans_per_day is None else self.scans_per_day,
            concurrent_scans if self.concurrent_scans is None else self.concurrent_scans,
        )

    @property
    def any(self) -> bool:
        return any(v is not None for v in (self.max_sites, self.scans_per_day, self.concurrent_scans))


async def custom_limits(user_id: uuid.UUID) -> CustomLimits:
    async with db_session(DbContext.system()) as session:
        row = await session.get(TenantLimits, user_id)
    if row is None:
        return CustomLimits()
    return CustomLimits(row.max_sites, row.scans_per_day, row.concurrent_scans)


async def module_overrides(user_id: uuid.UUID) -> dict[str, bool]:
    async with db_session(DbContext.system()) as session:
        rows = await session.execute(
            select(TenantModuleOverride.module_key, TenantModuleOverride.enabled).where(
                TenantModuleOverride.user_id == user_id
            )
        )
        return {k: bool(v) for k, v in rows.all()}


async def _eligible_on() -> Callable[[str], bool]:
    async with db_session(DbContext.system()) as session:
        rows = await session.execute(select(Module.key, Module.maintenance))
        usable = {k for k, maintenance in rows.all() if not maintenance}

    def eligible(key: str) -> bool:
        return key in usable and not is_active_module(key) and accuracy.may_enable(key)

    return eligible


async def checks_for(user_id: uuid.UUID, ordered_ids: Iterable[str], selected: list[str]) -> list[str]:
    """Apply this customer's module overrides to the checks a scan would run."""
    overrides = await module_overrides(user_id)
    if not overrides:
        return selected
    return apply_overrides(ordered_ids, selected, overrides, await _eligible_on())
