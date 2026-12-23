"""Independent ground truth for cms_exposure (Gate L, CI header-truth). Lab origins only.

    python3 oracle_cms.py ORIGIN [ORIGIN ...] > cms.json

Not the scanner's method: every question is asked the way the product's own users ask it.

    cms_version_disclosed  html.parser reads the generator tag and WordPress' RSS feed must name the same
                           version; for Joomla, the manifest and the language pack's must agree
    wp_users_listed        the whole REST list, and each listed author's public archive page must exist
    wp_xmlrpc_reachable    a real XML-RPC call (xmlrpc.client): system.listMethods
    wp_debug_log_exposed   PHP's log lines, every one parsed with its date
    wp_core_vulnerable     WordPress itself says which code runs (lab-only /?cw_truth=1: core version, the
    wp_plugin_vulnerable   plugins' and themes' own headers, read the way WordPress reads them); a component
    wp_theme_vulnerable    counts when the home page loads its files (core: when the version is disclosed),
                           and it is vulnerable when an OSV record on disk (test_corpus/osv/vulns, mounted at
                           /osv) lists that version, ranges evaluated here. Not the scanner's readme/?ver= rule.

WPScan is not used: its licence restricts commercial use.

Output (merged by oracles/headers/compare.py): {origin: {"cms_keys": ["<key>:<path>"], "notes": [...]}}.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import xmlrpc.client
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from html.parser import HTMLParser
from urllib.parse import urlparse

TLS = ssl._create_unverified_context()  # noqa: S323 (content, not certificates, is judged)
TLS.minimum_version = ssl.TLSVersion.TLSv1
TLS.set_ciphers("DEFAULT@SECLEVEL=0")


def get(url: str) -> tuple[int, str, str]:
    try:
        r = urllib.request.urlopen(url, timeout=20, context=TLS)  # noqa: S310
    except urllib.error.HTTPError as e:
        r = e
    return r.status, r.headers.get("Content-Type") or "", r.read(1 << 20).decode("utf-8", "replace")


class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.generators: list[str] = []
        self.body_class = ""
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        self.links += [a[k] for k in ("src", "href") if a.get(k)]
        if tag == "meta" and a.get("name", "").lower() == "generator":
            self.generators.append(a.get("content", ""))
        if tag == "body":
            self.body_class = a.get("class", "")


def parse(html: str) -> Page:
    p = Page()
    p.feed(html)
    return p


def xml_version(url: str) -> str:
    status, _, text = get(url)
    try:
        return (ET.fromstring(text).findtext("version") or "") if status == 200 else ""  # noqa: S314
    except ET.ParseError:
        return ""


def version(origin: str, home: Page) -> tuple[str, str] | None:
    for g in home.generators:
        if g.startswith("WordPress "):
            feed = get(origin + "/?feed=rss2")[2]
            m = re.search(r"<generator>https?://wordpress\.org/\?v=([\d.]+)</generator>", feed)
            if m and g == f"WordPress {m[1]}":
                return "/", g
        if g.startswith("Joomla!"):
            path = "/administrator/manifests/files/joomla.xml"
            core, pack = xml_version(origin + path), xml_version(origin + "/language/en-GB/install.xml")
            if core and core.split(".")[:2] == pack.split(".")[:2]:
                return path, f"Joomla {core} (language pack {pack})"
    return None


def users(origin: str) -> list[str]:
    status, _, text = get(origin + "/?rest_route=/wp/v2/users")
    try:
        rows = json.loads(text) if status == 200 else []
    except ValueError:
        return []
    if not isinstance(rows, list):
        return []
    return [u["slug"] for u in rows if f"author-{u['slug']}" in parse(get(f"{origin}/?author={u['id']}")[2]).body_class]


def methods(origin: str) -> int:
    try:
        with xmlrpc.client.ServerProxy(origin + "/xmlrpc.php", context=TLS if origin.startswith("https") else None) as s:
            names = s.system.listMethods()
    except Exception:  # noqa: BLE001 (any failure is the same fact: no XML-RPC here)
        return 0
    return len(names) if "wp.getUsersBlogs" in names else 0


def log_lines(origin: str) -> int:
    status, _, text = get(origin + "/wp-content/debug.log")
    n = 0
    for line in text.splitlines() if status == 200 and not text.lstrip().startswith("<") else []:
        m = re.match(r"\[([^\]]+) UTC\] PHP ", line)
        if m:
            datetime.strptime(m[1], "%d-%b-%Y %H:%M:%S")  # raises if it is not PHP's date
            n += 1
    return n


OSV_DIR = "/osv/vulns"


def dotted(v: str) -> tuple[int, ...] | None:
    parts = v.split(".")
    if not 1 <= len(parts) <= 4 or not all(p.isdigit() and (p == "0" or not p.startswith("0")) for p in parts):
        return None
    return tuple(int(p) for p in parts) + (0,) * (4 - len(parts))


def in_range(version: tuple[int, ...], events: list[dict[str, str]]) -> bool | None:
    """One OSV range: introduced/fixed/last_affected intervals, events sorted by version."""
    evs = []
    for e in events:
        for kind, v in e.items():
            at = (-1,) if v == "0" else dotted(v)
            if at is None:
                return None
            evs.append((at, kind))
    evs.sort()
    start = None
    for at, kind in evs:
        if kind == "introduced" and start is None:
            start = at
        elif kind in ("fixed", "limit") and start is not None:
            if start <= version < at:
                return True
            start = None
        elif kind == "last_affected" and start is not None:
            if start <= version <= at:
                return True
            start = None
    return start is not None and version >= start


def advisories(ecosystems: tuple[str, ...], name: str, version: str) -> list[str]:
    """Ids of the recorded OSV records that list this exact version."""
    v = dotted(version)
    out = []
    if v is None:
        return out
    for fn in sorted(os.listdir(OSV_DIR)):
        with open(os.path.join(OSV_DIR, fn), encoding="utf-8") as f:
            rec = json.load(f)
        if rec.get("withdrawn"):
            continue
        for a in rec.get("affected", []):
            pkg = a.get("package") or {}
            if pkg.get("ecosystem") not in ecosystems or pkg.get("name") != name:
                continue
            hit = version in a.get("versions", []) or any(
                in_range(v, r["events"]) for r in a.get("ranges", []) if r.get("type") == "ECOSYSTEM"
            )
            if hit and rec["id"] not in out:
                out.append(rec["id"])
    return out


def components(origin: str, home: Page, disclosed: tuple[str, str] | None) -> tuple[list[str], list[str]]:
    status, ctype, text = get(origin + "/?cw_truth=1")
    if status != 200 or "json" not in ctype:
        return [], []
    truth = json.loads(text)
    host = urlparse(origin).hostname
    loaded = set()
    for link in home.links:
        u = urlparse(link if "://" in link else origin + "/" + link.lstrip("/"))
        m = re.match(r"/wp-content/(plugins|themes)/([^/]+)/", u.path)
        if m and u.hostname == host:
            loaded.add((m[1], m[2]))
    keys, notes = [], []
    for link in home.links:  # TEMP-DIAG: remove before PR
        if "/wp-content/" in link:
            print(f"DIAG {origin} link {link!r}", file=sys.stderr)
    for slug in truth["plugins"]:  # TEMP-DIAG: remove before PR
        st, ct, tx = get(origin + f"/wp-content/plugins/{slug}/readme.txt")
        print(f"DIAG {origin} readme {slug} {st} {ct!r} {tx[:120]!r}", file=sys.stderr)
    if disclosed and disclosed[1] == f"WordPress {truth['core']}":
        if ids := advisories(("WordPress:Core", "WordPress"), "wordpress", truth["core"]):
            keys.append("wp_core_vulnerable:/")
            notes.append(f"cms: WordPress {truth['core']} listed by {', '.join(ids)}")
    for kind, eco, key, file in (
        ("plugins", "WordPress:Plugin", "wp_plugin_vulnerable", "readme.txt"),
        ("themes", "WordPress:Theme", "wp_theme_vulnerable", "style.css"),
    ):
        for slug, version in sorted(truth[kind].items()):
            if (kind, slug) not in loaded:
                continue
            if ids := advisories((eco,), slug, version):
                keys.append(f"{key}:/wp-content/{kind}/{slug}/{file}")
                notes.append(f"cms: {kind[:-1]} {slug} {version} listed by {', '.join(ids)}")
            else:
                notes.append(f"cms: {kind[:-1]} {slug} {version}: no record lists it")
    return keys, notes


def judge(origin: str) -> dict:
    keys, notes = [], []
    try:
        home = parse(get(origin + "/")[2])
        v = version(origin, home)
        if v:
            keys.append(f"cms_version_disclosed:{v[0]}")
            notes.append(f"cms: version {v[1]}")
        more, why = components(origin, home, v)
        keys += more
        notes += why
        if u := users(origin):
            keys.append("wp_users_listed:/")
            notes.append(f"cms: {len(u)} users listed")
        if n := methods(origin):
            keys.append("wp_xmlrpc_reachable:/xmlrpc.php")
            notes.append(f"cms: {n} XML-RPC methods")
        if n := log_lines(origin):
            keys.append("wp_debug_log_exposed:/wp-content/debug.log")
            notes.append(f"cms: {n} PHP log lines")
    except Exception as e:  # noqa: BLE001 (reported, and it fails the comparison)
        return {"cms_keys": [], "notes": [f"fetch failed (cms oracle): {urlparse(origin).hostname}: {type(e).__name__}: {e}"]}
    return {"cms_keys": sorted(keys), "notes": notes}


if __name__ == "__main__":
    origins = sys.argv[1:]
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(judge, origins))
    json.dump(dict(zip(origins, results, strict=True)), sys.stdout, indent=1)
