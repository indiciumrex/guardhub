"""Independent ground truth for cms_exposure (Gate L, CI header-truth). Lab origins only.

    python3 oracle_cms.py ORIGIN [ORIGIN ...] > cms.json

Not the scanner's method: every question is asked the way the product's own users ask it.

    cms_version_disclosed  html.parser reads the generator tag and WordPress' RSS feed must name the same
                           version; for Joomla, the manifest and the language pack's must agree
    wp_users_listed        the whole REST list, and each listed author's public archive page must exist
    wp_xmlrpc_reachable    a real XML-RPC call (xmlrpc.client): system.listMethods
    wp_debug_log_exposed   PHP's log lines, every one parsed with its date

WPScan is not used: its licence restricts commercial use.

Output (merged by oracles/headers/compare.py): {origin: {"cms_keys": ["<key>:<path>"], "notes": [...]}}.
"""

from __future__ import annotations

import json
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

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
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


def judge(origin: str) -> dict:
    keys, notes = [], []
    try:
        home = parse(get(origin + "/")[2])
        if v := version(origin, home):
            keys.append(f"cms_version_disclosed:{v[0]}")
            notes.append(f"cms: version {v[1]}")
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
