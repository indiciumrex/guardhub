"""Independent ground truth for domain_registration and third_party_scripts (Gate L, CI header-truth). Lab origins only.

    python3 oracle_registry.py ORIGIN [ORIGIN ...] > registry.json

Not the scanner's code: whoisit, a separate RDAP client, reads the registry's answer; this script applies the
published rules to the fields it returns.

    domain_expired                expiration_date more than a day ago
    domain_expiring_soon          expiration_date at most 14 days away
    domain_transfer_lock_missing  no "client/server transfer prohibited" among the status values (RFC 8056)

third_party_scripts: html5lib (a browser-grade parser, scripting on) finds the <script src> elements of the home page
that a browser would run, then its <link rel=stylesheet> and <iframe> loads; BIND's dig asks the lab's resolver. For a script on another domain without integrity whose
name, followed through its aliases, does not exist (NXDOMAIN), and whose domain does not exist either:

    script_domain_unregistered    the registry answers 404
    script_domain_lapsing         the registry's status is "redemption period" or "pending delete"
    resource_domain_unregistered / resource_domain_lapsing: the same for a stylesheet or frame (a script on the same
                                  domain wins: one key per domain)

In the lab every <name>.lab.test is a registered domain, so a host's domain is its last three labels there and its
last two elsewhere.

Output (merged by oracles/headers/compare.py):
{origin: {"domain_keys": ["<key>:<domain>"], "script_keys": ["<key>:<domain>"], "notes": [...]}}.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from urllib.parse import urljoin, urlsplit

import html5lib
import whoisit

REGISTRY = os.environ.get("REGISTRY_URL", "http://rdap.lab.test")
RESOLVER = os.environ.get("REGISTRY_DNS", "dns-res.lab.test")
JS_TYPE = re.compile(r"(module|(text|application)/(x-)?(java|ecma)script|text/(jscript|livescript|javascript1\.\d))?")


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


def domain_of(host: str) -> str:
    return ".".join(host.split(".")[-3 if host.endswith(".lab.test") else -2 :])


def run(*args: str) -> str:
    return subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=60).stdout


def page_of(origin: str) -> tuple[str, str]:
    """(final URL, HTML) of the home page; redirects only within the host."""
    url = origin + "/"
    for _ in range(4):
        meta, _, body = run("curl", "-sk", "--max-time", "15", "-D", "-", url).partition("\n\n")  # text mode: \r\n is \n
        if not meta.startswith("HTTP/"):
            raise OSError(f"no answer from {url}")  # an unread page must not pass for one without scripts
        code = meta.split(" ")[1]
        loc = re.search(r"(?im)^location:\s*(\S+)", meta)
        if code in ("301", "302", "303", "307", "308") and loc:
            url = urljoin(url, loc[1])
            if urlsplit(url).hostname != urlsplit(origin).hostname:
                return url, ""
            continue
        html = code == "200" and re.search(r"(?im)^content-type:\s*(text/html|application/xhtml)", meta)
        return url, body if html else ""
    return url, ""


def script_hosts(url: str, html: str) -> dict[str, str]:
    """Hosts of the scripts a browser would fetch and run without checking them, then of the stylesheets and frames it
    would load: host -> "script", "stylesheet" or "iframe" (a script wins for a host). Preloads and import maps only
    fetch or name a script and are not counted."""
    doc = html5lib.HTMLParser(namespaceHTMLElements=False).parse(html, scripting=True)
    inert = {id(e) for t in doc.iter("template") for e in t.iter()}
    base = next((urljoin(url, b.get("href")) for b in doc.iter("base") if b.get("href")), url)
    out: dict[str, str] = {}

    def add(el, ref: str, kind: str) -> None:
        if id(el) in inert or not ref.strip() or el.get("integrity"):
            return
        src = urlsplit(urljoin(base, ref.strip()))
        if src.hostname and src.scheme in ("http", "https") and not (url.startswith("https:") and src.scheme == "http"):
            out.setdefault(src.hostname.lower().rstrip("."), kind)

    for s in doc.iter("script"):
        if JS_TYPE.fullmatch((s.get("type") or "").strip().lower().split(";")[0]):
            add(s, s.get("src") or "", "script")
    for link in doc.iter("link"):
        if "stylesheet" in (link.get("rel") or "").lower().split():
            add(link, link.get("href") or "", "stylesheet")
    for frame in doc.iter("iframe"):
        add(frame, frame.get("src") or "", "iframe")
    return out


def dig(name: str) -> tuple[str, str]:
    """(status, the name at the end of the alias chain)."""
    for _ in range(5):
        out = run("dig", f"@{RESOLVER}", "+tries=2", "+time=3", "+noall", "+comments", "+answer", name, "A")
        status = (re.search(r"status: (\w+)", out) or ["", "FAILED"])[1]
        alias = {m[1].lower().rstrip("."): m[2].lower().rstrip(".") for m in re.finditer(r"(?m)^(\S+)\s+\d+\s+IN\s+CNAME\s+(\S+)", out)}
        before = name
        while name in alias:
            name = alias[name]
        if status != "NOERROR" or name == before or re.search(r"\sIN\s+A\s", out):
            break
    return status, name


def judge_scripts(origin: str) -> tuple[set[str], list[str]]:
    own, notes = domain_of(urlsplit(origin).hostname or ""), []
    found: dict[str, tuple[str, str]] = {}  # domain -> (kind, state): a script on the domain wins
    for host, kind in sorted(script_hosts(*page_of(origin)).items(), key=lambda hk: (hk[1] != "script", hk[0])):
        if re.fullmatch(r"[\d.]+|.*:.*|[^.]+", host) or domain_of(host) == own:
            continue
        status, end = dig(host)
        domain = domain_of(end)
        if status != "NXDOMAIN" or domain == own or dig(domain)[0] != "NXDOMAIN":
            notes.append(f"{kind} host {host}: {status}")
            continue
        raw = fetch(domain)
        state = {s.lower() for s in whoisit.parse(whoisit._bootstrap, "domain", domain, raw)["status"]} if raw else set()
        if raw is None:
            found.setdefault(domain, (kind, "unregistered"))
        elif state & {"redemption period", "pending delete"}:
            found.setdefault(domain, (kind, "lapsing"))
        notes.append(f"{kind} host {host}: NXDOMAIN, {domain} " + (f"is registered, {sorted(state)}" if raw else "is not registered"))
    keys = {f"{'script' if kind == 'script' else 'resource'}_domain_{st}:{d}" for d, (kind, st) in found.items()}
    return keys, notes


def truth(origin: str) -> dict:
    try:
        keys, notes = judge_scripts(origin)
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        keys, notes = set(), [f"fetch failed (registry oracle): scripts of {origin}: {e}"]
    t = registration(origin)
    return {"domain_keys": t["domain_keys"], "script_keys": sorted(keys), "notes": t["notes"] + notes}


def registration(origin: str) -> dict:
    domain = domain_of(urlsplit(origin).hostname or "")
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
