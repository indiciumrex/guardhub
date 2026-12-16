"""Published legal texts customers consent to, versioned and pinned by SHA-256.

- `active-testing`: the active-testing terms (final prompt item 6); ACTIVE_TOS_VERSION and
  ACTIVE_TOS_SHA256. Unpublished: every customer active scan stays refused.
- `kvkk`: the KVKK information notice and consent a buyer accepts before paying;
  KVKK_NOTICE_VERSION and KVKK_NOTICE_SHA256. Unpublished: no checkout opens.
- `terms`, `privacy`, `refunds`: the public site's Terms of Service, Privacy Policy and Refund
  Policy (pages /terms, /privacy, /refunds); LEGAL_<KIND>_VERSION and LEGAL_<KIND>_SHA256.
  Unpublished: the page says the text is not published yet.

The texts are never in the repository. The founder places each approved file on the server
(LEGAL_DIR, mounted read-only) as `<kind>-<version>.txt` (+ `.tr.txt` for the Turkish
translation). A text counts as published only when the English file's SHA-256 equals the pinned
hash: a missing, changed or unreadable file means "not published" and its page answers 404.
"""

from __future__ import annotations

import hashlib
import logging
import re
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Query
from pydantic import BaseModel

from guardhub_api.common.errors import NotFoundError
from guardhub_api.config import get_settings

log = logging.getLogger(__name__)

MAX_BYTES = 64 * 1024
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$")  # no path separators, no ".."
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class PublishedTerms(BaseModel):
    version: str
    sha256: str  # of the English (canonical) text
    locale: Literal["en", "tr"]  # the language of `text` (English when no translation is placed)
    text: str
    text_sha256: str  # of `text` exactly as served: what a consent to this text records


def _read(path: Path) -> bytes | None:
    try:
        if not path.is_file() or path.stat().st_size > MAX_BYTES:
            return None
        return path.read_bytes()
    except OSError:
        return None


Kind = Literal["active-testing", "kvkk", "terms", "privacy", "refunds"]
SITE_POLICIES: tuple[Kind, ...] = ("terms", "privacy", "refunds")


def _pin(kind: Kind) -> tuple[str, str]:
    s = get_settings()
    if kind == "kvkk":
        return s.kvkk_notice_version.strip(), s.kvkk_notice_sha256.strip().lower()
    if kind in SITE_POLICIES:
        version, digest = getattr(s, f"legal_{kind}_version"), getattr(s, f"legal_{kind}_sha256")
        return str(version).strip(), str(digest).strip().lower()
    return s.active_tos_version.strip(), s.active_tos_sha256.strip().lower()


def _translation_pin(kind: Kind) -> str | None:
    """The Turkish file's required SHA-256; "" = any Turkish file is shown; None = none is.
    The KVKK notice and the site policies are binding texts: their translation must be pinned
    to be shown."""
    s = get_settings()
    if kind == "kvkk" or kind in SITE_POLICIES:
        raw = s.kvkk_notice_sha256_tr if kind == "kvkk" else getattr(s, f"legal_{kind}_sha256_tr")
        pin = str(raw).strip().lower()
        return pin if _SHA_RE.match(pin) else None
    return ""


def published_document(kind: Kind, locale: str = "en") -> PublishedTerms | None:
    s = get_settings()
    version, digest = _pin(kind)
    if not s.legal_dir or not _VERSION_RE.match(version) or ".." in version or not _SHA_RE.match(digest):
        return None
    base = Path(s.legal_dir)
    canonical = _read(base / f"{kind}-{version}.txt")
    if canonical is None or hashlib.sha256(canonical).hexdigest() != digest:
        if canonical is not None:
            log.warning("legal_text_hash_mismatch", extra={"kind": kind, "version": version})
        return None
    try:
        text = canonical.decode("utf-8")
    except UnicodeDecodeError:
        return None
    pin = _translation_pin(kind)
    if locale == "tr" and pin is not None:
        translated = _read(base / f"{kind}-{version}.tr.txt")
        tr_digest = hashlib.sha256(translated).hexdigest() if translated is not None else ""
        if translated is not None and pin and tr_digest != pin:
            log.warning("legal_translation_hash_mismatch", extra={"kind": kind, "version": version})
        elif translated is not None:
            try:
                return PublishedTerms(
                    version=version,
                    sha256=digest,
                    locale="tr",
                    text=translated.decode("utf-8"),
                    text_sha256=tr_digest,
                )
            except UnicodeDecodeError:
                pass  # a broken translation falls back to the canonical English text
    return PublishedTerms(version=version, sha256=digest, locale="en", text=text, text_sha256=digest)


def published_terms(locale: str = "en") -> PublishedTerms | None:
    """The active-testing terms (kept for its callers)."""
    return published_document("active-testing", locale)


def published_kvkk(locale: str = "en") -> PublishedTerms | None:
    return published_document("kvkk", locale)


router = APIRouter(prefix="/legal", tags=["legal"])


@router.get("/active-testing")
async def active_testing_terms(locale: Literal["en", "tr"] = Query("en")) -> PublishedTerms:
    """Public: the exact terms text customers consent to, or 404 while none is published."""
    terms = published_terms(locale)
    if terms is None:
        raise NotFoundError("terms_not_published", "The active-testing terms are not published yet.")
    return terms


@router.get("/kvkk")
async def kvkk_notice(locale: Literal["en", "tr"] = Query("en")) -> PublishedTerms:
    """Public: the exact KVKK notice and consent text a buyer accepts, or 404 while none is
    published (then no checkout opens)."""
    notice = published_kvkk(locale)
    if notice is None:
        raise NotFoundError("kvkk_not_published", "The KVKK notice is not published yet.")
    return notice


@router.get("/{kind}", include_in_schema=True)
async def site_policy(
    kind: Literal["terms", "privacy", "refunds"], locale: Literal["en", "tr"] = Query("en")
) -> PublishedTerms:
    """Public: the Terms of Service, Privacy Policy or Refund Policy exactly as published, or 404
    while it is not."""
    doc = published_document(kind, locale)
    if doc is None:
        raise NotFoundError("policy_not_published", "This policy is not published yet.")
    return doc
