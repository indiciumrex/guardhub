"""Anomaly detection status (GET /admin/anomaly/status, docs/admin/anomaly.md).

Real traffic = scans started by customer accounts or without an account (public scans); scans
started by admin accounts (owner tests, observe scans, lab runs) never count. Data is sufficient
when the first real scan is at least MIN_HISTORY_DAYS old AND at least MIN_SCANS_30D real scans
finished in the last 30 days. Detectors run (on this request, read-only, nothing stored) only
when the platform setting `flags.anomaly_detection` is on AND the data is sufficient.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from typing import Literal

from pydantic import BaseModel
from sqlalchemy import ColumnElement, Date, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from guardhub_api.anomaly import registry
from guardhub_api.anomaly.detector import DayCount, Signal, Window
from guardhub_api.auth.security import SessionClaims
from guardhub_api.db.models import Scan, User
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.platform import service as platform

SETTING_KEY = "flags.anomaly_detection"
MIN_HISTORY_DAYS = 30
MIN_SCANS_30D = 300
WINDOW_DAYS = 29  # 28 baseline days + the evaluated day (yesterday, the last complete UTC day)
FINISHED = ("done", "failed")

State = Literal["off", "insufficient_data", "on"]


class Requirements(BaseModel):
    min_history_days: int
    min_scans_30d: int


class DataView(BaseModel):
    first_real_scan_at: datetime | None
    history_days: int
    real_scans_30d: int
    sufficient: bool


class DetectorView(BaseModel):
    name: str
    inputs: list[str]
    running: bool


class SignalView(BaseModel):
    detector: str
    kind: str
    severity: str
    day: date
    metrics: dict[str, float]


class AnomalyStatus(BaseModel):
    state: State
    setting_enabled: bool
    requirements: Requirements
    data: DataView
    detectors: list[DetectorView]
    signals: list[SignalView]
    evaluated_at: datetime | None


def _real_traffic() -> ColumnElement[bool]:
    return or_(Scan.user_id.is_(None), User.role == "user")


def sufficient(history_days: int, scans_30d: int) -> bool:
    return history_days >= MIN_HISTORY_DAYS and scans_30d >= MIN_SCANS_30D


def state_of(setting_on: bool, enough: bool) -> State:
    if not setting_on:
        return "off"
    return "on" if enough else "insufficient_data"


async def _window(session: AsyncSession, today: date) -> Window:
    first = today - timedelta(days=WINDOW_DAYS)
    day = cast(func.timezone("UTC", Scan.created_at), Date)
    rows = (
        await session.execute(
            select(day, func.count(), func.count().filter(Scan.status == "failed"))
            .outerjoin(User, User.id == Scan.user_id)
            .where(
                _real_traffic(),
                Scan.status.in_(FINISHED),
                Scan.created_at >= datetime.combine(first, datetime.min.time(), UTC),
                Scan.created_at < datetime.combine(today, datetime.min.time(), UTC),
            )
            .group_by(day)
        )
    ).all()
    by_day = {d: (int(n), int(f)) for d, n, f in rows}
    days = tuple(
        DayCount(d, *by_day.get(d, (0, 0))) for d in (first + timedelta(days=i) for i in range(WINDOW_DAYS))
    )
    return Window(days)


async def status(claims: SessionClaims) -> AnomalyStatus:
    now = datetime.now(UTC)
    setting_on = await platform.flag(SETTING_KEY)
    async with db_session(DbContext(role="admin", user_id=claims.user_id)) as session:
        joined = Scan.__table__.outerjoin(User.__table__, User.id == Scan.user_id)
        first_at = (
            await session.execute(
                select(func.min(Scan.created_at)).select_from(joined).where(_real_traffic())
            )
        ).scalar_one()
        scans_30d = (
            await session.execute(
                select(func.count())
                .select_from(joined)
                .where(
                    _real_traffic(), Scan.status.in_(FINISHED), Scan.created_at >= now - timedelta(days=30)
                )
            )
        ).scalar_one()
        history_days = (now - first_at).days if first_at is not None else 0
        enough = sufficient(history_days, int(scans_30d))
        detectors = registry.enabled(setting_on, enough)
        signals: list[Signal] = []
        if detectors:
            window = await _window(session, now.date())
            signals = [s for d in detectors for s in d.evaluate(window)]
    running = {d.name for d in detectors}
    return AnomalyStatus(
        state=state_of(setting_on, enough),
        setting_enabled=setting_on,
        requirements=Requirements(min_history_days=MIN_HISTORY_DAYS, min_scans_30d=MIN_SCANS_30D),
        data=DataView(
            first_real_scan_at=first_at,
            history_days=history_days,
            real_scans_30d=int(scans_30d),
            sufficient=enough,
        ),
        detectors=[
            DetectorView(name=d.name, inputs=list(d.inputs), running=d.name in running)
            for d in registry.REGISTERED
        ],
        signals=[
            SignalView(detector=s.detector, kind=s.kind, severity=s.severity, day=s.day, metrics=s.metrics)
            for s in signals
        ],
        evaluated_at=now if detectors else None,
    )
