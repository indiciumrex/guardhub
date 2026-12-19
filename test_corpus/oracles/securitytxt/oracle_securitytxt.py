"""Independent ground truth for security_txt (Gate L, CI header-truth). Lab origins only.

    python3 oracle_securitytxt.py ORIGIN [ORIGIN ...] > sectxt.json

Not the scanner's method: the file's content is judged by sectxt (the RFC 9116 parser Internet.nl
uses), fetched with Python's own urllib. This script only decides which answer holds a file, by the
check's declared rules (docs/checks/security_txt.md), and maps sectxt's error codes to keys:

    no_contact                                -> security_txt_contact_missing
    no_expire, multi_expire, invalid_expiry   -> security_txt_expires_invalid
    expired (with one readable date)          -> security_txt_expired

A file is an HTTP 200 in which sectxt itself reads a field RFC 9116 names, not an HTML document and
not the answer the site gives to an unknown address. 404, 410 and any other 200 mean no file. Every
other answer (401, 403, 5xx...) is undetermined: noted, no key. sectxt's other codes (no signature,
no Canonical match...) are outside the check and only noted.

Output (merged by oracles/headers/compare.py): {origin: {"sectxt_keys": ["<key>:<path>"], "notes": [...]}}.
TLS is not judged here: certificates are not verified (the lab's CA, expired and self-signed targets).
"""

from __future__ import annotations

import json
import re
import ssl
import sys
import urllib.error
import urllib.request

from sectxt import Parser

WELL_KNOWN, LEGACY = "/.well-known/security.txt", "/security.txt"
CODES = {
    "no_contact": "security_txt_contact_missing",
    "no_expire": "security_txt_expires_invalid",
    "multi_expire": "security_txt_expires_invalid",
    "invalid_expiry": "security_txt_expires_invalid",
    "expired": "security_txt_expired",
}
HTML = re.compile(rb"<!doctype\s+html|<html|<head|<body", re.IGNORECASE)

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
ctx.set_ciphers("ALL:@SECLEVEL=0")


def fetch(url: str) -> tuple[int, bytes, str]:
    """(status, body, final URL); status 0 = no HTTP answer, body = the error."""
    try:
        with urllib.request.urlopen(url, timeout=20, context=ctx) as r:  # noqa: S310 (lab origins)
            return r.status, r.read(1 << 20), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, b"", url
    except Exception as e:  # noqa: BLE001 (any failure to fetch is the same fact)
        return 0, str(e).encode(), url


def look(origin: str, path: str, notes: list[str]) -> tuple[str, list[str]]:
    """("file" | "none" | "unknown", sectxt's error codes)."""
    status, body, final = fetch(origin + path)
    if status in (404, 410):
        notes.append(f"{path} -> {status}")
        return "none", []
    if status != 200:
        notes.append(f"{path} -> {status or 'no answer: ' + body.decode(errors='replace')}: undetermined")
        return "unknown", []
    p = Parser(body)
    fields = {ln["field_name"] for ln in p.lines if ln["type"] == "field"} & set(Parser.known_fields)
    # an empty "Contact:" line is an error line to sectxt, still a line of a security.txt
    empty = any(ln["type"] == "error" and ln["value"].split(":")[0].lower() in Parser.known_fields for ln in p.lines)
    if HTML.search(body[:4096]) or not (fields or empty) or fetch(origin + "/no-such-page-oracle")[:2] == (200, body):
        notes.append(f"{path} -> 200 ({final}), not a security.txt")
        return "none", []
    codes = sorted({e["code"] for e in p.errors})
    notes.append(f"{path} -> 200 ({final}), sectxt: {', '.join(codes) or 'no error'}")
    return "file", codes


def judge(origin: str) -> dict:
    notes: list[str] = []
    if fetch(origin + "/")[0] == 0:
        notes.append("home page: no answer (security_txt oracle)")
    path = WELL_KNOWN
    keys: set[str] = set()
    state, codes = look(origin, path, notes)
    if state == "none":
        path = LEGACY
        state, codes = look(origin, path, notes)
        if state == "none":
            keys.add(f"security_txt_missing:{WELL_KNOWN}")
        elif state == "file":
            keys.add(f"security_txt_legacy_location:{LEGACY}")
    if state == "file":
        found = {CODES[c] for c in codes if c in CODES}
        if "security_txt_expires_invalid" in found:  # no single readable date to have passed
            found.discard("security_txt_expired")
        keys |= {f"{k}:{path}" for k in found}
    return {"sectxt_keys": sorted(keys), "notes": notes}


if __name__ == "__main__":
    json.dump({o: judge(o.rstrip("/")) for o in sys.argv[1:]}, sys.stdout, indent=1)
