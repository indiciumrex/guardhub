"""Pydantic response models for scans (docs/architecture.md §4.4)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from guardhub_api.findings.contract_gen import EvidenceKind, Severity


class ChallengeRequest(BaseModel):
    target_url: str = Field(min_length=1, max_length=2048)


ScanStatus = Literal["queued", "running", "done", "failed", "cancelled"]
ScanTrigger = Literal["manual", "scheduled", "ci", "observe"]
CheckStatus = Literal["queued", "running", "done", "failed"]


class SeverityCounts(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class ScanSummary(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID | None
    target_url: str
    status: ScanStatus
    trigger: ScanTrigger
    score: int | None
    finding_counts: SeverityCounts
    failed_checks: list[str]
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None


class ProgressItem(BaseModel):
    check_id: str
    name: str
    status: CheckStatus
    reason: str | None = None  # a failed check's reason code (budget_exceeded = safe stop, ...)


class EvidenceView(BaseModel):
    kind: EvidenceKind
    location: str
    redacted_payload: str


class FindingView(BaseModel):
    id: uuid.UUID
    check_id: str
    finding_key: str
    severity: Severity
    title: str
    summary: str
    why: str
    fix: str
    evidence: EvidenceView | None
    status: Literal["open", "fixed", "ignored"]


class ActiveCoverage(BaseModel):
    """How much of the site an active scan reached (the report's "scan coverage"). Never a
    security signal: how thorough the crawl was, not what it found."""

    pages_crawled: int
    points_tested: int
    requests: int
    active_checks: list[str]


class ScanView(ScanSummary):
    progress: list[ProgressItem]
    findings: list[FindingView]
    coverage: ActiveCoverage | None = None  # active scans only; null for passive/repo scans


class DiffItem(BaseModel):
    fingerprint: str
    check_id: str
    finding_key: str
    severity: Severity
    title: str
    summary: str


class ScanDiffView(BaseModel):
    """docs/architecture.md §8.3: derived, never stored. Never carries evidence."""

    scan_id: uuid.UUID
    base_scan_id: uuid.UUID | None
    project_id: uuid.UUID
    score: int | None
    base_score: int | None
    score_delta: int | None
    compared_checks: list[str]
    skipped_checks: list[str]
    new: list[DiffItem]
    regressed: list[DiffItem]
    fixed: list[DiffItem]
    unchanged_count: int


class TrendPoint(BaseModel):
    scan_id: uuid.UUID
    finished_at: datetime | None
    score: int | None
    trigger: ScanTrigger
