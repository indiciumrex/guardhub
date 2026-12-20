"""Every evidence kind of the finding contract can be stored: a kind the contract allows and the
table refuses would fail the whole scan result, not just that finding."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import get_args

import pytest
from redis.asyncio import Redis
from sqlalchemy import text

from guardhub_api.db.models import Scan
from guardhub_api.db.session import DbContext, db_session
from guardhub_api.findings.contract_gen import EvidenceKind
from guardhub_api.scans.ingest import handle_event

from .conftest import raw_finding


@pytest.mark.parametrize("kind", get_args(EvidenceKind))
async def test_every_contract_kind_is_stored(client: object, redis: Redis, kind: str) -> None:
    host = f"kind-{uuid.uuid4().hex[:8]}.example"
    async with db_session(DbContext.system()) as session:
        scan = Scan(
            target_url=f"https://{host}",
            status="running",
            checks=["security_headers"],
            public_token_hash=uuid.uuid4().hex,
        )
        session.add(scan)
        await session.flush()
        scan_id = scan.id
    finding = raw_finding("security_headers", "csp_missing", f"https://{host}/", {})
    finding["evidence"] = {"kind": kind, "location": f"https://{host}/", "redacted_payload": "lab"}
    await handle_event(
        redis,
        {
            "v": 1,
            "type": "scan.completed",
            "scan_id": str(scan_id),
            "at": datetime.now(UTC).isoformat(),
            "findings": [finding],
            "check_results": [{"check_id": "security_headers", "status": "done"}],
        },
    )
    async with db_session(DbContext.system()) as session:
        row = await session.execute(
            text(
                "SELECT s.status, e.kind FROM scans s JOIN findings f ON f.scan_id = s.id "
                "JOIN evidence e ON e.finding_id = f.id WHERE s.id = :id"
            ),
            {"id": scan_id},
        )
        assert row.one() == ("done", kind)
