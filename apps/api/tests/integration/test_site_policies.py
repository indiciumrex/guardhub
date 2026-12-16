"""The public site policies (/legal/terms, /legal/privacy, /legal/refunds): anonymous, served only
as the pinned file in LEGAL_DIR, 404 until then; unknown kinds are not served at all."""

from __future__ import annotations

import hashlib
from pathlib import Path

import httpx
import pytest

from guardhub_api.config import get_settings

TEXT = b"GuardHub Refund Policy\nVersion 2099-01-01\n"


async def test_policies_are_404_until_published_then_exact(
    client: httpx.AsyncClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for kind in ("terms", "privacy", "refunds"):
        r = await client.get(f"/api/v1/legal/{kind}")
        assert r.status_code == 404 and r.json()["error"]["code"] == "policy_not_published"
    assert (await client.get("/api/v1/legal/cookies")).status_code in (404, 422)

    s = get_settings()
    monkeypatch.setattr(s, "legal_dir", str(tmp_path))
    monkeypatch.setattr(s, "legal_refunds_version", "2099-01-01")
    monkeypatch.setattr(s, "legal_refunds_sha256", hashlib.sha256(TEXT).hexdigest())
    (tmp_path / "refunds-2099-01-01.txt").write_bytes(TEXT)
    r = await client.get("/api/v1/legal/refunds", params={"locale": "tr"})
    assert r.status_code == 200
    body = r.json()
    assert body["text"] == TEXT.decode() and body["locale"] == "en" and body["version"] == "2099-01-01"
    assert (await client.get("/api/v1/legal/terms")).status_code == 404  # each policy has its own pin
