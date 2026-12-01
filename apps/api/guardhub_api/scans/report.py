"""The per-scan PDF report a customer downloads and sends to their client (docs/customer/scan-pdf-report.md).

Read-only. Authorisation is the scan page's own: the caller's RLS context (DbContext.for_user)
plus the owner check, so a customer can only export their own scans (anyone else's is 404).
The content is the same `ScanView` the scan page shows (localised catalog texts; evidence is the
stored masked payload), plus CWE/CVE ids from the taxonomy and KEV/EPSS from the threat-intel
cache. Every export is audited (`scan.report_exported`) before the file leaves the API.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime

from redis.asyncio import Redis

from guardhub_api.auth.security import SessionClaims
from guardhub_api.common import audit, ratelimit
from guardhub_api.common.errors import ConflictError
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.findings.taxonomy import Classification, classify
from guardhub_api.intel import service as intel
from guardhub_api.reports import scan_pdf
from guardhub_api.scans import repository
from guardhub_api.scans import service as scan_service

RATE_LIMIT = 30  # PDF exports per user per hour: rendering is CPU work
RATE_WINDOW = 3600


async def owned_pdf(
    redis: Redis, claims: SessionClaims, scan_id: uuid.UUID, locale: str
) -> tuple[bytes, str]:
    """(PDF bytes, file name) for the caller's own finished scan, in English or Turkish."""
    lang = scan_pdf.report_locale(locale)
    async with db_session(DbContext.for_user(claims.user_id, claims.role)) as session:
        scan = await scan_service.get_owned(session, claims, scan_id)
        if scan.status != "done":
            raise ConflictError("scan_not_finished", "The report is available once the scan has finished.")
        await ratelimit.enforce(redis, "scan-report-pdf", str(claims.user_id), RATE_LIMIT, RATE_WINDOW)
        view = await scan_service.build_view(session, redis, scan, lang)
        findings = await repository.findings_for_diff(session, scan.id)  # no evidence: ids only
    references: dict[uuid.UUID, Classification] = {
        f.id: classify(f.check_id, f.finding_key, dict(f.params or {})) for f in findings
    }
    by_key = {str(fid): c.cves for fid, c in references.items() if c.cves}
    threats = {uuid.UUID(k): v for k, v in (await intel.threats_for(redis, by_key)).items()}
    data = scan_pdf.ScanReportData(
        view=view, locale=lang, generated_at=datetime.now(UTC), references=references, threats=threats
    )
    content = await asyncio.to_thread(scan_pdf.render_pdf, data)
    actor = f"{'admin' if claims.role == 'admin' else 'user'}:{claims.user_id}"
    async with db_session(DbContext.system()) as session:
        await audit.record(
            session,
            actor=actor,
            action="scan.report_exported",
            target=str(scan_id),
            metadata={
                "format": "pdf",
                "locale": lang,
                "findings": str(len(view.findings)),
                "observe": str(view.trigger == "observe").lower(),
            },
        )
    return content, scan_pdf.file_name(view)
