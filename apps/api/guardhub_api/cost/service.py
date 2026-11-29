"""Cost & resource view for the admin console (docs/admin/cost.md): reads as admin (RLS:
privileged), aggregates in guardhub_api/cost/aggregate.py, prices in cost/prices.py.

Customer e-mail addresses and target hosts are masked as in the reports (reports/export.py);
a customer row links to /admin/customers/{id} by its id.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from pydantic import BaseModel
from sqlalchemy import func, select

from guardhub_api.auth.security import SessionClaims
from guardhub_api.common import audit
from guardhub_api.common.errors import UnprocessableError
from guardhub_api.cost import aggregate, prices
from guardhub_api.db.models import ActiveRequestLog, Finding, PlatformSetting, Scan, User
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.findings.contract_gen import ACTIVE_CHECK_IDS
from guardhub_api.reports.export import mask_email, mask_host

DAYS = (7, 30, 90)
MAX_SCANS = 50_000  # scan rows read per request; more sets `truncated`
MAX_TENANTS = 500
TOP_SCANS = 10
REQUEST_LOG_RETENTION_DAYS = 30  # migration 0018: the active request log is purged after 30 days
ACTIVE = frozenset(ACTIVE_CHECK_IDS)

TenantKind = Literal["customer", "admin", "anonymous"]


class UsageView(BaseModel):
    scans: int
    completed: int
    failed: int
    timed_out: int
    cancelled: int
    unfinished: int
    timed_scans: int
    duration_total_seconds: float
    duration_p50_seconds: float | None
    duration_p95_seconds: float | None
    queue_wait_p50_seconds: float | None
    queue_wait_p95_seconds: float | None
    active_scans: int
    request_logged_scans: int
    requests_sent: int | None  # None = not recorded
    requests_not_sent: int | None
    findings: int
    estimate: prices.Estimate | None  # None = no unit prices set


class TenantUsage(BaseModel):
    kind: TenantKind
    user_id: uuid.UUID | None  # a customer's id links to /admin/customers/{id}
    label: str  # masked e-mail, or "" for scans without an account
    usage: UsageView


class ModuleView(BaseModel):
    check_id: str
    active: bool
    runs: int
    could_not_run: int
    findings: int
    requests_sent: int | None
    requests_not_sent: int | None
    request_logged_scans: int


class TopScan(BaseModel):
    scan_id: uuid.UUID
    tenant_kind: TenantKind
    user_id: uuid.UUID | None
    tenant_label: str
    target: str  # masked host
    trigger: str
    outcome: str
    created_at: datetime
    duration_seconds: float
    checks: int
    findings: int
    requests_sent: int | None


class PricesView(BaseModel):
    currency: str
    per_scan_minute: str | None
    per_1k_requests: str | None
    any_set: bool
    updated_at: datetime | None
    updated_by: str | None


class CostView(BaseModel):
    days: int
    since: datetime
    generated_at: datetime
    truncated: bool
    per_check_timing_recorded: bool  # always False today: only whole scans are timed
    request_log_retention_days: int
    prices: PricesView
    totals: UsageView
    tenants: list[TenantUsage]
    tenants_truncated: bool
    modules: list[ModuleView]
    top_scans: list[TopScan]


def _ctx(claims: SessionClaims) -> DbContext:
    return DbContext(role="admin", user_id=claims.user_id)


def _usage(u: aggregate.Usage, unit: prices.UnitPrices) -> UsageView:
    return UsageView(
        scans=u.scans,
        completed=u.completed,
        failed=u.failed,
        timed_out=u.timed_out,
        cancelled=u.cancelled,
        unfinished=u.unfinished,
        timed_scans=u.timed_scans,
        duration_total_seconds=round(u.duration_total_seconds, 1),
        duration_p50_seconds=u.duration_p50_seconds,
        duration_p95_seconds=u.duration_p95_seconds,
        queue_wait_p50_seconds=u.queue_wait_p50_seconds,
        queue_wait_p95_seconds=u.queue_wait_p95_seconds,
        active_scans=u.active_scans,
        request_logged_scans=u.request_logged_scans,
        requests_sent=u.requests_sent,
        requests_not_sent=u.requests_not_sent,
        findings=u.findings,
        estimate=prices.estimate(unit, u.duration_total_seconds, u.requests_sent),
    )


def _kind(user_id: uuid.UUID | None, roles: dict[uuid.UUID, str]) -> TenantKind:
    if user_id is None:
        return "anonymous"
    return "admin" if roles.get(user_id) == "admin" else "customer"


def _prices_view(row: PlatformSetting | None, emails: dict[uuid.UUID, str]) -> PricesView:
    p = prices.load(row.value if row is not None else None)
    return PricesView(
        currency=p.currency,
        per_scan_minute=p.per_scan_minute,
        per_1k_requests=p.per_1k_requests,
        any_set=p.any_set,
        updated_at=row.updated_at if row is not None else None,
        updated_by=emails.get(row.updated_by) if row is not None and row.updated_by else None,
    )


async def view(claims: SessionClaims, days: int) -> CostView:
    if days not in DAYS:
        raise UnprocessableError("days_invalid", "Choose 7, 30 or 90 days.", {"allowed": "7,30,90"})
    now = datetime.now(UTC)
    since = now - timedelta(days=days)
    async with db_session(_ctx(claims)) as session:
        result = (
            await session.execute(
                select(
                    Scan.id,
                    Scan.user_id,
                    Scan.status,
                    Scan.error,
                    Scan.trigger,
                    Scan.target_url,
                    Scan.checks,
                    Scan.failed_checks,
                    Scan.created_at,
                    Scan.started_at,
                    Scan.finished_at,
                )
                .where(Scan.created_at >= since)
                .order_by(Scan.created_at.desc())
                .limit(MAX_SCANS + 1)
            )
        ).all()
        finding_rows = (
            await session.execute(
                select(Finding.scan_id, Finding.check_id, func.count())
                .join(Scan, Scan.id == Finding.scan_id)
                .where(Scan.created_at >= since)
                .group_by(Finding.scan_id, Finding.check_id)
            )
        ).all()
        request_rows = (
            await session.execute(
                select(
                    ActiveRequestLog.scan_id, ActiveRequestLog.module, ActiveRequestLog.outcome, func.count()
                )
                .join(Scan, Scan.id == ActiveRequestLog.scan_id)
                .where(Scan.created_at >= since)
                .group_by(ActiveRequestLog.scan_id, ActiveRequestLog.module, ActiveRequestLog.outcome)
            )
        ).all()
        price_row = await session.get(PlatformSetting, prices.SETTING_KEY)
        user_ids = {r[1] for r in result if r[1] is not None}
        if price_row is not None and price_row.updated_by is not None:
            user_ids.add(price_row.updated_by)
        users = (
            (await session.execute(select(User.id, User.email, User.role).where(User.id.in_(user_ids)))).all()
            if user_ids
            else []
        )

    truncated = len(result) > MAX_SCANS
    rows = [
        aggregate.ScanRow(
            id=sid,
            user_id=uid,
            status=status,
            error=error,
            trigger=trigger,
            target_url=target,
            checks=tuple(checks or ()),
            failed_checks=tuple(failed or ()),
            created_at=created,
            started_at=started,
            finished_at=finished,
        )
        for sid, uid, status, error, trigger, target, checks, failed, created, started, finished in result[
            :MAX_SCANS
        ]
    ]
    kept = {r.id for r in rows}
    by_scan_check = {(s, c): int(n) for s, c, n in finding_rows if s in kept}
    findings_by_scan: dict[uuid.UUID, int] = {}
    for (s, _c), n in by_scan_check.items():
        findings_by_scan[s] = findings_by_scan.get(s, 0) + n
    tallies: dict[uuid.UUID, aggregate.RequestTally] = {}
    for s, module, out, n in request_rows:
        if s in kept:
            tallies.setdefault(s, aggregate.RequestTally()).add(module, out, int(n))

    emails = {uid: email for uid, email, _ in users}
    roles = {uid: role for uid, _, role in users}
    unit_view = _prices_view(price_row, emails)
    unit = prices.load(price_row.value if price_row is not None else None)

    def label(uid: uuid.UUID | None) -> str:
        return mask_email(emails[uid]) if uid is not None and uid in emails else ""

    totals = aggregate.summarise(rows, findings_by_scan, tallies, ACTIVE)
    groups = aggregate.by_tenant(rows)
    tenant_list = [
        TenantUsage(
            kind=_kind(uid, roles),
            user_id=uid,
            label=label(uid),
            usage=_usage(aggregate.summarise(scans, findings_by_scan, tallies, ACTIVE), unit),
        )
        for uid, scans in groups.items()
    ]
    tenant_list.sort(key=lambda t: (-t.usage.duration_total_seconds, -t.usage.scans, t.label))

    modules = [
        ModuleView(
            check_id=m.check_id,
            active=m.check_id in ACTIVE,
            runs=m.runs,
            could_not_run=m.could_not_run,
            findings=m.findings,
            requests_sent=m.requests_sent,
            requests_not_sent=m.requests_not_sent,
            request_logged_scans=m.request_logged_scans,
        )
        for m in aggregate.per_module(rows, by_scan_check, tallies)
    ]

    timed = [(d, r) for r in rows if (d := aggregate.duration_seconds(r)) is not None]
    timed.sort(key=lambda x: (-x[0], str(x[1].id)))
    top = [
        TopScan(
            scan_id=r.id,
            tenant_kind=_kind(r.user_id, roles),
            user_id=r.user_id,
            tenant_label=label(r.user_id),
            target=mask_host(r.target_url),
            trigger=r.trigger,
            outcome=aggregate.outcome(r),
            created_at=r.created_at,
            duration_seconds=d,
            checks=len(r.checks),
            findings=findings_by_scan.get(r.id, 0),
            requests_sent=tallies[r.id].total_sent if r.id in tallies else None,
        )
        for d, r in timed[:TOP_SCANS]
    ]

    return CostView(
        days=days,
        since=since,
        generated_at=now,
        truncated=truncated,
        per_check_timing_recorded=False,
        request_log_retention_days=REQUEST_LOG_RETENTION_DAYS,
        prices=unit_view,
        totals=_usage(totals, unit),
        tenants=tenant_list[:MAX_TENANTS],
        tenants_truncated=len(tenant_list) > MAX_TENANTS,
        modules=modules,
        top_scans=top,
    )


# ---- unit prices (config.manage, audited) ----


async def prices_view(claims: SessionClaims) -> PricesView:
    async with db_session(_ctx(claims)) as session:
        row = await session.get(PlatformSetting, prices.SETTING_KEY)
        emails: dict[uuid.UUID, str] = {}
        if row is not None and row.updated_by is not None:
            u = await session.get(User, row.updated_by)
            if u is not None:
                emails[u.id] = u.email
    return _prices_view(row, emails)


async def set_prices(claims: SessionClaims, new: prices.UnitPrices, reason: str = "") -> PricesView:
    """Store the unit prices (no price at all removes the row) and audit before -> after."""
    async with db_session(_ctx(claims)) as session:
        row = await session.get(PlatformSetting, prices.SETTING_KEY, with_for_update=True)
        before = prices.load(row.value if row is not None else None)
        if not new.any_set:
            if row is not None:
                await session.delete(row)
        elif row is None:
            session.add(
                PlatformSetting(
                    key=prices.SETTING_KEY,
                    value=new.model_dump(mode="json"),
                    updated_by=claims.user_id,
                    updated_at=datetime.now(UTC),
                )
            )
        else:
            row.value = new.model_dump(mode="json")
            row.updated_by, row.updated_at = claims.user_id, datetime.now(UTC)
        await session.flush()
        await audit.record(
            session,
            actor=f"admin:{claims.user_id}",
            action="cost.prices_changed",
            target=prices.SETTING_KEY,
            metadata={
                "currency_from": before.currency if before.any_set else "",
                "currency_to": new.currency if new.any_set else "",
                "per_scan_minute_from": before.per_scan_minute or "",
                "per_scan_minute_to": new.per_scan_minute or "",
                "per_1k_requests_from": before.per_1k_requests or "",
                "per_1k_requests_to": new.per_1k_requests or "",
                "reason": reason[:200],
            },
        )
    return await prices_view(claims)
