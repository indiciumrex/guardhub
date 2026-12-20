"""Independent ground truth for domain_registration (Gate L, CI header-truth). Lab origins only.

    python3 oracle_registry.py ORIGIN [ORIGIN ...] > registry.json

Not the scanner's code: whoisit, a separate RDAP client, reads the registry's answer; this script applies the
published rules to the fields it returns.

    domain_expired                expiration_date more than a day ago
    domain_expiring_soon          expiration_date at most 14 days away
    domain_transfer_lock_missing  no "client/server transfer prohibited" among the status values (RFC 8056)

In the lab every <name>.lab.test is a registered domain, so a host's domain is its last three labels.

Output (merged by oracles/headers/compare.py): {origin: {"domain_keys": ["<key>:<domain>"], "notes": [...]}}.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import whoisit

REGISTRY = os.environ.get("REGISTRY_URL", "http://rdap.lab.test")


def fetch(domain: str) -> dict | None:
    """The registry's entry, None when it says the domain does not exist."""
    deadline = time.time() + 120
    while True:
        try:
            with urllib.request.urlopen(f"{REGISTRY}/domain/{domain}", timeout=10) as r:  # noqa: S310 - fixed lab URL
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise
        except OSError:
            if time.time() > deadline:
                raise
            time.sleep(2)


def judge(raw: dict, domain: str, now: datetime) -> tuple[set[str], str]:
    d = whoisit.parse(whoisit._bootstrap, "domain", domain, raw)
    keys, until, status = set(), d["expiration_date"], {s.lower() for s in d["status"]}
    if until and until < now - timedelta(days=1):
        return {"domain_expired"}, f"expired {until:%Y-%m-%d}"
    if until and until <= now + timedelta(days=14):
        keys.add("domain_expiring_soon")
    if status and not status & {"client transfer prohibited", "server transfer prohibited"}:
        keys.add("domain_transfer_lock_missing")
    return keys, f"expires {until:%Y-%m-%d}, {sorted(status)}" if until else f"no expiration date, {sorted(status)}"


def truth(origin: str) -> dict:
    domain = ".".join((urlsplit(origin).hostname or "").split(".")[-3:])
    try:
        raw = fetch(domain)
    except (OSError, ValueError) as e:
        return {"domain_keys": [], "notes": [f"fetch failed (registry oracle): {domain}: {e}"]}
    if raw is None:
        return {"domain_keys": [], "notes": [f"{domain} is not registered"]}
    keys, note = judge(raw, domain, datetime.now(UTC))
    return {"domain_keys": sorted(f"{k}:{domain}" for k in keys), "notes": [f"{domain}: {note}"]}


if __name__ == "__main__":
    print(json.dumps({o: truth(o) for o in sys.argv[1:]}, indent=1))
