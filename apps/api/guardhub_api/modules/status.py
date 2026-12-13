"""Modules & status (admin, read-only): every module's state, plan tier, scope, last lab gate and
the findings it owns, a changelog, and a summary strip. Nothing here is written by hand:

- modules: the `modules` table (registry.list_modules) with the committed lab scorecards
  (modules/scorecards.py: Gate L passive, Gate M active);
- the findings a module owns: check-ids.json (contract_gen.CHECK_FINDING_KEYS, and FINDING_OWNERS
  for the single-owner rule the scanner applies, checks.ApplyOwnership);
- changelog: the expand-only migrations that touch the `modules` table (shipped in the API image,
  ops/migrations) and the admin audit trail of module switches and settings;
- summary: iyzico_subscriptions.public_price_list, the very function behind GET /public/plans, so the
  console and the landing page cannot show different numbers.
"""

from __future__ import annotations

import ast
import re
from datetime import UTC, date, datetime
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from guardhub_api.billing import iyzico_subscriptions as iyzico_subs
from guardhub_api.common import audit
from guardhub_api.config import get_settings
from guardhub_api.findings.contract_gen import (
    ACTIVE_CHECK_IDS,
    CHECK_FINDING_KEYS,
    FINDING_OWNERS,
    REPO_CHECK_IDS,
)
from guardhub_api.modules import registry
from guardhub_api.modules.scorecards import GateView

Status = Literal["live", "maintenance", "off", "planned"]
Scope = Literal["passive", "active", "repo", "feature"]


class Handover(BaseModel):
    key: str  # finding key
    check: str  # the other module (the legacy reporter, or the new owner)


class ModuleStatus(BaseModel):
    key: str
    name: str
    category: str
    status: Status  # live | maintenance | off (gate met, switched off) | planned (gate not met yet)
    plan: str  # modules.min_plan: the lowest plan that includes it
    scope: Scope
    gate: GateView | None
    owns: list[str]  # finding keys this module alone reports (when it runs)
    takes_over: list[Handover]  # keys it took from an older module (that one reports them until this runs)
    hands_over: list[Handover]  # keys a newer module owns (reported here only while that one is off)
    last_change: datetime | None  # newest changelog entry naming this module


class ChangelogEntry(BaseModel):
    at: datetime
    source: Literal["migration", "admin"]
    kind: str  # migration: added | plan | changed; admin: the audit action (module.toggle, ...)
    ref: str  # migration revision or audit id
    title: str  # migration: its docstring's first line (English, from the code); admin: ""
    modules: list[str]
    changes: dict[str, str]  # admin: before/after (never secrets)


class PlanCount(BaseModel):
    key: str
    modules: int
    active_modules: int


class StatusSummary(BaseModel):
    live_checks: int  # == len(GET /public/plans .enabled_checks)
    plans: list[PlanCount]


class ModuleStatusView(BaseModel):
    summary: StatusSummary
    modules: list[ModuleStatus]
    changelog: list[ChangelogEntry]


# ----------------------------------------------------------------------------------- migrations


class _Migration(BaseModel):
    revision: str
    at: datetime
    title: str
    kind: str
    text: str


def _migrations_dir() -> Path:
    # <root>/packages/shared -> <root>/ops/migrations/versions (the repository and the API image)
    return get_settings().shared_dir.parent.parent / "ops" / "migrations" / "versions"


_DATE = re.compile(r"^Create Date:\s*(\d{4}-\d{2}-\d{2})", re.M)
_REV = re.compile(r"^Revision ID:\s*(\S+)", re.M)


@lru_cache(maxsize=2)
def _module_migrations(path: Path) -> tuple[_Migration, ...]:
    """The migrations that write the `modules` table, newest first. Unreadable files are skipped:
    the changelog is a view, never a reason for the page to fail."""
    out: list[_Migration] = []
    for f in sorted(path.glob("*.py")) if path.is_dir() else []:
        try:
            text = f.read_text(encoding="utf-8")
            doc = ast.get_docstring(ast.parse(text)) or ""
        except (OSError, SyntaxError, ValueError):
            continue
        writes = re.search(r"(INSERT INTO|UPDATE|DELETE FROM)\s+modules\b", text)
        when, rev = _DATE.search(doc), _REV.search(doc)
        if not writes or not when or not rev:
            continue
        kind = "added" if "INSERT INTO modules" in text else "plan" if "min_plan" in text else "changed"
        out.append(
            _Migration(
                revision=rev.group(1),
                at=datetime.combine(date.fromisoformat(when.group(1)), datetime.min.time(), UTC),
                title=doc.strip().splitlines()[0].strip(),
                kind=kind,
                text=text,
            )
        )
    out.sort(key=lambda m: (m.at, m.revision), reverse=True)
    return tuple(out)


def _named(text: str, keys: list[str]) -> list[str]:
    return [k for k in keys if re.search(rf"[\"']{re.escape(k)}[\"']", text)]


# ----------------------------------------------------------------------------------- the view


def _status(m: registry.ModuleView) -> Status:
    if m.status == "active":
        return "live"
    if m.status == "maintenance":
        return "maintenance"
    if not m.is_check or (m.gate is not None and m.gate.measured and m.gate.meets_gate):
        return "off"
    return "planned"


def _scope(key: str, is_check: bool) -> Scope:
    if not is_check:
        return "feature"
    if key in ACTIVE_CHECK_IDS:
        return "active"
    return "repo" if key in REPO_CHECK_IDS else "passive"


async def module_status(session: AsyncSession, *, audit_limit: int = 30) -> ModuleStatusView:
    modules = await registry.list_modules(session)
    keys = [m.key for m in modules]
    changelog: list[ChangelogEntry] = [
        ChangelogEntry(
            at=mig.at,
            source="migration",
            kind=mig.kind,
            ref=mig.revision,
            title=mig.title,
            modules=_named(mig.text, keys),
            changes={},
        )
        for mig in _module_migrations(_migrations_dir())
    ]
    for row in await audit.list_recent(session, audit_limit, action="module."):
        changelog.append(
            ChangelogEntry(
                at=row.at,
                source="admin",
                kind=row.action,
                ref=str(row.id),
                title="",
                modules=[row.target] if row.target in keys else [],
                changes={k: str(v) for k, v in (row.metadata_ or {}).items() if k != "ip_hash"},
            )
        )
    changelog = [c for c in changelog if c.modules]
    changelog.sort(key=lambda c: c.at, reverse=True)

    last: dict[str, datetime] = {}
    for c in changelog:
        for k in c.modules:
            last.setdefault(k, c.at)

    rows: list[ModuleStatus] = []
    for m in modules:
        legacy = FINDING_OWNERS.get(m.key, {})
        rows.append(
            ModuleStatus(
                key=m.key,
                name=m.name,
                category=m.category,
                status=_status(m),
                plan=m.min_plan,
                scope=_scope(m.key, m.is_check),
                gate=m.gate,
                owns=[k for k in CHECK_FINDING_KEYS.get(m.key, {}) if k not in legacy],
                takes_over=[
                    Handover(key=k, check=c)
                    for c, owned in FINDING_OWNERS.items()
                    for k, owner in owned.items()
                    if owner == m.key
                ],
                hands_over=[Handover(key=k, check=o) for k, o in legacy.items()],
                last_change=last.get(m.key),
            )
        )

    prices = await iyzico_subs.public_price_list()
    summary = StatusSummary(
        live_checks=len(prices.enabled_checks),
        plans=[
            PlanCount(key=p.key, modules=p.modules, active_modules=p.active_modules) for p in prices.plans
        ],
    )
    return ModuleStatusView(summary=summary, modules=rows, changelog=changelog[:40])
