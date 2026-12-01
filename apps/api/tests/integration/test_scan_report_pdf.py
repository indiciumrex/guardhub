"""Per-scan PDF report against real PostgreSQL + Redis (docs/customer/scan-pdf-report.md):
the owner gets a real PDF (attachment, no-store, audited), another customer gets 404 (RLS + owner
check, never a hint the scan exists), no session gets 401, an unfinished scan gets 409."""

from __future__ import annotations

import hashlib
import uuid

from redis.asyncio import Redis
from sqlalchemy import select

from guardhub_api.config import get_settings
from guardhub_api.db.models import AuditLog, Evidence, Finding, Scan, User
from guardhub_api.db.session import DbContext, db_session

from .conftest import new_client, signed_in


async def _user_id(email: str) -> uuid.UUID:
    async with db_session(DbContext.system()) as session:
        return (await session.execute(select(User.id).where(User.email == email))).scalar_one()


async def _scan(user_id: uuid.UUID, *, status: str = "done") -> uuid.UUID:
    evidence_id = uuid.uuid4()
    cipher = get_settings().keyring
    async with db_session(DbContext.system()) as session:
        scan = Scan(
            user_id=user_id,
            target_url="https://şirket.example.com",
            status=status,
            trigger="manual",
            checks=["info_leak"],
            score=85,
            public_token_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
        )
        session.add(scan)
        await session.flush()
        finding = Finding(
            scan_id=scan.id,
            check_id="info_leak",
            finding_key="server_version_disclosed",
            severity="low",
            title_key="t",
            plain_summary="s",
            fix_guidance="f",
            params={"header": "Server", "value": "nginx/1.18.0"},
            fingerprint=uuid.uuid4().hex,
            evidence_ref=evidence_id,
            status="open",
        )
        session.add(finding)
        await session.flush()
        session.add(
            Evidence(
                id=evidence_id,
                finding_id=finding.id,
                kind="http_header",
                location="https://şirket.example.com/",
                redacted_payload=cipher.encrypt(
                    "Server: nginx/1.18.0", associated_data=str(evidence_id).encode()
                ),
            )
        )
        return scan.id


async def test_owner_downloads_pdf_others_cannot(redis: Redis) -> None:
    async with new_client() as owner, new_client("198.51.100.8") as other, new_client("198.51.100.9") as anon:
        email, _ = await signed_in(owner)
        await signed_in(other)
        scan_id = await _scan(await _user_id(email))
        url = f"/api/v1/scans/{scan_id}/report.pdf"

        r = await owner.get(url, params={"locale": "tr"})
        assert r.status_code == 200, r.text
        assert r.headers["content-type"] == "application/pdf"
        assert r.content.startswith(b"%PDF-")
        assert r.headers["cache-control"] == "no-store"
        disposition = r.headers["content-disposition"]
        assert disposition.startswith('attachment; filename="guardhub-report-')
        assert disposition.endswith('.pdf"')
        assert b"DejaVuSans" in r.content and b"Helvetica" not in r.content

        # another customer: the same 404 as a scan that does not exist
        r = await other.get(url)
        assert r.status_code == 404
        assert r.json()["error"]["code"] == "scan_not_found"
        assert (await other.get(f"/api/v1/scans/{uuid.uuid4()}/report.pdf")).status_code == 404

        # no session
        assert (await anon.get(url)).status_code == 401

    async with db_session(DbContext.system()) as session:
        rows = (
            (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.action == "scan.report_exported", AuditLog.target == str(scan_id)
                    )
                )
            )
            .scalars()
            .all()
        )
    assert len(rows) == 1  # only the owner's export; the refused ones leave no export record
    assert rows[0].metadata_["locale"] == "tr"
    assert rows[0].metadata_["observe"] == "false"


async def test_unfinished_scan_has_no_report(redis: Redis) -> None:
    async with new_client("198.51.100.10") as owner:
        email, _ = await signed_in(owner)
        scan_id = await _scan(await _user_id(email), status="running")
        r = await owner.get(f"/api/v1/scans/{scan_id}/report.pdf")
        assert r.status_code == 409
        assert r.json()["error"]["code"] == "scan_not_finished"
