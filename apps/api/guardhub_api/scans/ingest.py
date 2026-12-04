"""Scanner event ingestion: consumes `gh:events` and persists scan results (ADR-0002).

The scanner returns raw technical findings. This layer validates each one against the shared
contract (packages/shared), keeps only known check/finding keys, takes the severity from the
catalog (deterministic, §2.6), encrypts evidence at rest, and computes the score. It also stores
which checks failed (so a diff never calls them "fixed", §8.3) and, once a PROJECT scan is done,
queues its change alert (`notify_scan`, §8.4) after the commit.
Delivery is at-least-once, so every handler is idempotent (a finished scan is never rewritten, and
the alert job has a per-scan id plus per-scan notification rows).
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import UTC, datetime
from typing import Any  # JSON event payloads are untyped until validated

from pydantic import ValidationError
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from guardhub_api.active import log as active_log
from guardhub_api.active import owner_scan
from guardhub_api.config import get_settings
from guardhub_api.db.models import Evidence, Finding, Scan
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.findings.catalog import text_key
from guardhub_api.findings.contract_gen import ACTIVE_CHECK_IDS, CHECK_FINDING_KEYS, RawFinding
from guardhub_api.findings.scoring import compute_score
from guardhub_api.findings.taxonomy import classify
from guardhub_api.health import counters
from guardhub_api.intel import service as intel
from guardhub_api.jobs import client as jobs
from guardhub_api.scans import repository
from guardhub_api.scans.schemas import ActiveCoverage

log = logging.getLogger("guardhub.ingest")

MAX_FINDINGS_PER_SCAN = 500
SCAN_FAILURE_CODES = {
    "target_unreachable",
    "target_blocked",
    "timeout",
    "internal",
    "repo_access_lost",
    "repo_empty",
    # active scans (ADR-0008)
    "active_disabled",
    "active_killed",
    "ownership_unproven",
    "target_stressed",
}


_FRACTION = re.compile(r"(\.\d{6})\d+")  # Go's RFC 3339 nanoseconds: Python takes microseconds


def _parse_time(value: object) -> datetime:
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(_FRACTION.sub(r"\1", value.replace("Z", "+00:00")))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            pass
    return datetime.now(UTC)


def validate_findings(raw: object, allowed_checks: set[str]) -> list[RawFinding]:
    """Keep only well-formed findings for checks this scan actually requested; dedupe by fingerprint."""
    if not isinstance(raw, list):
        return []
    out: dict[str, RawFinding] = {}
    for item in raw[:MAX_FINDINGS_PER_SCAN]:
        try:
            finding = RawFinding.model_validate(item)
        except ValidationError:
            log.warning("invalid_raw_finding_dropped")
            continue
        known = CHECK_FINDING_KEYS.get(finding.check_id, {})
        if finding.check_id not in allowed_checks or finding.finding_key not in known:
            log.warning(
                "unknown_finding_dropped", extra={"check_id": finding.check_id, "key": finding.finding_key}
            )
            continue
        # The catalog severity is authoritative: same finding → same severity → same score.
        finding = finding.model_copy(update={"severity": known[finding.finding_key]})
        out.setdefault(finding.fingerprint, finding)
    return list(out.values())


MAX_REQUEST_LOG_ENTRIES = 2000  # > the scan budget (300) incl. redirect hops and refusals
_LOG_TEXT = {"module": 64, "payload_id": 96, "payload_sha256": 64, "path": 2048, "param": 256, "outcome": 32}


async def _store_request_log(scan_id: uuid.UUID, event: dict[str, Any]) -> None:
    """active.request_log -> the append-only active_request_log table (ADR-0008 §6).

    A redelivered event would append the entries twice, so a scan that already has entries is
    skipped (the scanner sends the log once, before scan.completed).
    """
    try:
        consent_id = uuid.UUID(str(event.get("consent_id")))
    except ValueError:
        log.warning("request_log_without_consent", extra={"scan_id": str(scan_id)})
        return
    entries = event.get("entries")
    if not isinstance(entries, list):
        return
    rows = []
    for e in entries[:MAX_REQUEST_LOG_ENTRIES]:
        if not isinstance(e, dict) or e.get("method") != "GET":
            continue
        row: dict[str, Any] = {k: str(e.get(k) or "")[:n] or None for k, n in _LOG_TEXT.items()}
        if any(row[k] is None for k in ("module", "payload_id", "path", "outcome")):
            continue
        session_name = e.get("session")
        rows.append(
            {
                **row,
                "scan_id": scan_id,
                "consent_id": consent_id,
                "at": _parse_time(e.get("at")),
                "method": "GET",
                "session": session_name if session_name in ("A", "B") else None,
                "status": int(e["status"]) if isinstance(e.get("status"), int) else None,
                "length": int(e["length"]) if isinstance(e.get("length"), int) else None,
                "latency_ms": int(e["latency_ms"]) if isinstance(e.get("latency_ms"), int) else None,
            }
        )
    async with db_session(DbContext.system()) as session:
        if await repository.get(session, scan_id) is None:
            log.warning("request_log_for_unknown_scan", extra={"scan_id": str(scan_id)})
            return
        if await active_log.has_entries(session, scan_id):
            return
        await active_log.append(session, rows)
    log.info("active_request_log_stored", extra={"scan_id": str(scan_id), "entries": str(len(rows))})


async def handle_event(redis: Redis, event: dict[str, Any]) -> None:
    if event.get("v") != 1:
        log.warning("unsupported_event_version", extra={"v": str(event.get("v"))})
        return
    try:
        scan_id = uuid.UUID(str(event.get("scan_id")))
    except ValueError:
        log.warning("event_without_valid_scan_id")
        return
    kind = event.get("type")
    at = _parse_time(event.get("at"))
    if kind == "active.request_log":
        await _store_request_log(scan_id, event)
        return
    notify = False
    active_origin: str | None = None
    cves: list[str] = []
    async with db_session(DbContext.system()) as session:
        scan = await repository.get(session, scan_id, for_update=True)
        if scan is None:
            log.warning("event_for_unknown_scan", extra={"scan_id": str(scan_id)})
            return
        active_origin = _ended_active_origin(scan, kind)
        if scan.status == "cancelled":
            # an admin cancelled it (admin control centre): later scanner events never reopen it
            log.info("event_for_cancelled_scan", extra={"scan_id": str(scan_id), "type": str(kind)})
        elif scan.status in ("done", "failed"):
            # Idempotent: already final. A redelivered completion re-queues the alert job, in case
            # the first delivery committed the scan but failed to queue it (the job is idempotent).
            notify = kind == "scan.completed" and scan.status == "done" and scan.project_id is not None
        elif kind == "scan.started":
            scan.status = "running"
            scan.started_at = scan.started_at or at
        elif kind == "scan.failed":
            error = str(event.get("error"))
            scan.status = "failed"
            scan.error = error if error in SCAN_FAILURE_CODES else "internal"
            scan.finished_at = at
        elif kind == "scan.completed":
            cves = await _apply_completed(session, scan, event, at)
            await _record_check_health(redis, event.get("check_results"))
            notify = scan.project_id is not None
        else:
            log.warning("unknown_event_type", extra={"type": str(kind)})
    if active_origin is not None:
        # an owner-target active scan ended: its origin may be tested again (owner_scan.py)
        await owner_scan.release_origin_lock(redis, active_origin, scan_id)
    # threat intel (§18): the scanner scores these public ids (EPSS). Best effort, never raises.
    await intel.register_cves(redis, cves)
    if notify:
        # After the commit, so the job always sees the finished scan. If this raises, the event
        # stays pending and is retried (see above).
        await jobs.enqueue_notify_scan(scan_id)
        await jobs.enqueue_webhook_fanout("scan.completed", str(scan_id))  # owner's webhooks only


def _ended_active_origin(scan: Scan, kind: object) -> str | None:
    """The origin of an active scan this event ends (its one-per-origin lock is then released)."""
    if kind in ("scan.completed", "scan.failed") and any(c in ACTIVE_CHECK_IDS for c in scan.checks):
        return scan.target_url
    return None


async def _apply_completed(
    session: AsyncSession, scan: Scan, event: dict[str, Any], at: datetime
) -> list[str]:
    """Store the findings and finish the scan; returns the CVE ids they reference (threat intel)."""
    cipher = get_settings().keyring
    findings = validate_findings(event.get("findings"), set(scan.checks))
    cves: set[str] = set()
    for raw in findings:
        cves.update(classify(raw.check_id, raw.finding_key, dict(raw.params)).cves)
        evidence_id = uuid.uuid4()
        finding = Finding(
            scan_id=scan.id,
            check_id=raw.check_id,
            finding_key=raw.finding_key,
            severity=raw.severity,
            title_key=text_key(raw.check_id, raw.finding_key, "title"),
            plain_summary=text_key(raw.check_id, raw.finding_key, "summary"),
            fix_guidance=text_key(raw.check_id, raw.finding_key, "fix"),
            params=dict(raw.params),
            fingerprint=raw.fingerprint,
            status="open",
        )
        evidence = Evidence(
            id=evidence_id,
            kind=raw.evidence.kind,
            location=raw.evidence.location,
            redacted_payload=cipher.encrypt(
                raw.evidence.redacted_payload, associated_data=str(evidence_id).encode()
            ),
        )
        await repository.add_finding_with_evidence(session, finding, evidence)
    scan.failed_checks = failed_check_ids(event.get("check_results"), scan.checks)
    scan.check_errors = failed_check_reasons(event.get("check_results"), scan.failed_checks)
    scan.active_coverage = active_coverage(event.get("coverage"))
    scan.score = compute_score(f.severity for f in findings)
    scan.status = "done"
    scan.started_at = scan.started_at or at
    scan.finished_at = at
    return sorted(cves)


def active_coverage(raw: object) -> dict[str, object] | None:
    """The scanner's coverage payload, kept only in the ActiveCoverage shape (counts + id list);
    anything malformed, or absent (every passive and repository scan), is stored as null."""
    if not isinstance(raw, dict):
        return None
    try:
        return ActiveCoverage.model_validate(raw).model_dump()
    except ValidationError:
        return None


def failed_check_ids(check_results: object, requested: list[str]) -> list[str]:
    """Requested checks that did not report `done`, in the scan's check order (§8.3).

    `failed` results count, and so does a requested check with no result at all: a check we have
    no successful result for must never make its old findings look "fixed".
    """
    done: set[str] = set()
    if isinstance(check_results, list):
        done = {
            item["check_id"]
            for item in check_results
            if isinstance(item, dict)
            and isinstance(item.get("check_id"), str)
            and item.get("status") == "done"
        }
    return [c for c in requested if c not in done]


_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
# A check that stopped on purpose to protect the target (do-no-harm): the per-scan request budget,
# the target-stress breaker, or a stop/kill. "Incomplete (safe stop)", not a module failure.
SAFE_STOP_REASONS = frozenset({"budget_exceeded", "target_stressed", "active_killed"})


def failed_check_reasons(check_results: object, failed: list[str]) -> dict[str, str]:
    """The scanner's reason code for every failed check; "no_result" if it sent none.

    Codes are kept only in their expected shape (lower-case identifier); anything else is
    recorded as "internal", never stored verbatim.
    """
    reasons: dict[str, str] = {}
    if isinstance(check_results, list):
        for item in check_results:
            if not isinstance(item, dict) or item.get("status") == "done":
                continue
            check_id, code = item.get("check_id"), item.get("error")
            if isinstance(check_id, str) and check_id in failed:
                reasons[check_id] = code if isinstance(code, str) and _REASON_RE.match(code) else "internal"
    return {c: reasons.get(c, "no_result") for c in failed}


async def _record_check_health(redis: Redis, check_results: object) -> None:
    if not isinstance(check_results, list):
        return
    for item in check_results:
        if isinstance(item, dict) and isinstance(item.get("check_id"), str):
            await counters.record_check_result(redis, item["check_id"], ok=item.get("status") == "done")


def decode_payload(fields: dict[str, str]) -> dict[str, Any] | None:
    try:
        data = json.loads(fields.get("payload", ""))
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None
