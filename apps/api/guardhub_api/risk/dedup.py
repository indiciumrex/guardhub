"""Cross-check deduplication within one target.

Findings are already grouped by fingerprint (the same finding across scans). On top of that, two
DIFFERENT checks can report the same weakness at the same place (e.g. security_headers and
header_quality both on CWE-693 at https://example.com/). Those are grouped:

- key: (normalised target origin, primary CWE = the first CWE id of the finding kind,
  normalised location);
- only a group with more than one check is a duplicate set; findings without a CWE, and false
  positives, are never grouped;
- the primary is the most urgent member: band, then score, then the strongest verification, then
  the fingerprint (so ties are deterministic);
- every member from another check is a duplicate of the primary, with a reason. Members from the
  primary's own check stay on their own (different finding kinds of one check are not duplicates).

Nothing is hidden: duplicates keep their own row, score and SLA, and are listed under the primary.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Final
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict

from guardhub_api.risk.engine import BANDS, Band

_VERIFICATION_RANK: Final[dict[str, int]] = {"active_proof": 0, "evidence": 1, "indicative": 2}
_DEFAULT_PORTS: Final[dict[str, int]] = {"http": 80, "https": 443}


def normalise_location(location: str | None, target_url: str) -> str:
    """Lower-case scheme and host, drop default ports, query and fragment, and a trailing slash.
    A non-URL location (a repository path) is only trimmed. No location: the target itself."""
    raw = (location or "").strip() or target_url.strip()
    parts = urlsplit(raw)
    if parts.scheme.lower() not in _DEFAULT_PORTS or not parts.hostname:
        return raw
    scheme = parts.scheme.lower()
    host = parts.hostname.lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = host if port in (None, _DEFAULT_PORTS[scheme]) else f"{host}:{port}"
    path = parts.path.rstrip("/") or "/"
    return f"{scheme}://{netloc}{path}"


def target_key(target_url: str) -> str:
    """The target a finding belongs to: the origin of a URL, else the trimmed text."""
    loc = normalise_location(None, target_url)
    parts = urlsplit(loc)
    return f"{parts.scheme}://{parts.netloc}" if parts.netloc else loc


class Member(BaseModel):
    model_config = ConfigDict(frozen=True)

    fingerprint: str
    check_id: str
    finding_key: str
    target_url: str
    location: str | None
    cwe: tuple[str, ...]
    band: Band | None  # None: excluded (false positive), never grouped
    score: int
    verification: str


class Duplicate(BaseModel):
    model_config = ConfigDict(frozen=True)

    fingerprint: str
    check_id: str
    finding_key: str
    reason: str
    params: dict[str, str]


class DedupResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    duplicates: dict[str, tuple[Duplicate, ...]]  # primary fingerprint -> its duplicates
    duplicate_of: dict[str, Duplicate]  # duplicate fingerprint -> the primary (as a Duplicate)


def _order(m: Member) -> tuple[int, int, int, str]:
    band = BANDS.index(m.band) if m.band else len(BANDS)
    return (band, -m.score, _VERIFICATION_RANK.get(m.verification, 9), m.fingerprint)


def deduplicate(members: list[Member]) -> DedupResult:
    buckets: dict[tuple[str, str, str], list[Member]] = defaultdict(list)
    for m in members:
        if m.band is None or not m.cwe:
            continue
        key = (target_key(m.target_url), m.cwe[0], normalise_location(m.location, m.target_url))
        buckets[key].append(m)
    duplicates: dict[str, tuple[Duplicate, ...]] = {}
    duplicate_of: dict[str, Duplicate] = {}
    for (_target, cwe, loc), group in sorted(buckets.items()):
        if len({m.check_id for m in group}) < 2:
            continue
        ordered = sorted(group, key=_order)
        primary = ordered[0]
        dups: list[Duplicate] = []
        for m in ordered[1:]:
            if m.check_id == primary.check_id:
                continue
            params = {
                "cwe": cwe,
                "location": loc,
                "primary": f"{primary.check_id}/{primary.finding_key}",
                "duplicate": f"{m.check_id}/{m.finding_key}",
            }
            reason = (
                f"Same weakness ({cwe}) at the same location ({loc}): {m.check_id}/{m.finding_key} "
                f"duplicates {primary.check_id}/{primary.finding_key}, which is the primary "
                f"(ordered by band, score, verification, then fingerprint)."
            )
            dups.append(
                Duplicate(
                    fingerprint=m.fingerprint,
                    check_id=m.check_id,
                    finding_key=m.finding_key,
                    reason=reason,
                    params=params,
                )
            )
            duplicate_of[m.fingerprint] = Duplicate(
                fingerprint=primary.fingerprint,
                check_id=primary.check_id,
                finding_key=primary.finding_key,
                reason=reason,
                params=params,
            )
        if dups:
            duplicates[primary.fingerprint] = tuple(dups)
    return DedupResult(duplicates=duplicates, duplicate_of=duplicate_of)
