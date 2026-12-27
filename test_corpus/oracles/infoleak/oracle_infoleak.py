"""Independent ground truth for info_leak (Gate L, CI header-truth). Lab origins only.

    python3 oracle_infoleak.py ORIGIN [ORIGIN ...] > infoleak.json
    (env ZAP_PROXY=http://host:8090: also OWASP ZAP's passive rules, through that ZAP daemon)

Not the scanner's code. Two readings, both GET-only, of the pages info_leak reads: the home page,
a path that does not exist (the oracle's own, not the scanner's probe path) and the common asset
folders /uploads/ /images/ /assets/ /static/ /backup/.

1. Own reading (direct fetch, Python's standard library): headers parsed per name; pages parsed
   with html.parser (title, h1, element ids and classes), text with entities decoded. Debug pages
   are recognised by the markup of each framework's own error template:
     Django       technical_500/404.html footer: "DEBUG = True" ... "Django settings file"
     Laravel      Ignition: window.ignite / an ignition script
     Rails        "Action Controller: Exception caught" title, or "Rails.root:"
     Werkzeug     "<title>... // Werkzeug Debugger</title>", or its ?__debugger__=yes resources
     ASP.NET Core Developer Exception Page: <h1> "An unhandled exception occurred while processing
                  the request." and the element id="stackpage"
     Symfony      ErrorHandler exception_full: <h1 class="logo"> "Symfony Exception" and an element
                  of class exception-message-wrapper
   Stack traces by their line formats (Python, Java, .NET, PHP, Node, Ruby, Go's runtime traceback).
   Private addresses with Python's ipaddress, RFC 1918 networks only, in the response headers that
   carry server-side addresses (never request echoes such as X-Forwarded-For).
2. ZAP (2.17.0, pinned): every URL is fetched again through the ZAP daemon; once its passive scan
   has drained, its alerts on those URLs must be in the truth:
     10036-2 Server version leak (home page)        -> server_version_disclosed
     10037   X-Powered-By, value with a digit       -> framework_version_disclosed
     10061   X-AspNet(Mvc)-Version                  -> framework_version_disclosed
     10033   Directory Browsing (asset folders, 200)-> directory_listing_enabled
   ZAP's other rules here (2 private IP in bodies, 90022 application errors, 10023 debug errors)
   are noted only: they read bodies and phrases that info_leak deliberately does not.
   A key only ZAP finds is noted "zap-only"; the truth is the union.

Output (merged by oracles/headers/compare.py): {origin: {"info_keys": [...], "notes": [...]}}.
"""

from __future__ import annotations

import html
import ipaddress
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser

FOLDERS = ["/uploads/", "/images/", "/assets/", "/static/", "/backup/"]
ADDRESS_HEADERS = ["location", "content-location", "refresh", "via", "x-backend-server", "x-server-ip",
                   "x-upstream", "x-real-server", "x-served-by"]  # fmt: skip
RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
CAP = 256 << 10
UA = "guardhub-lab-oracle/infoleak"

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE  # content, not TLS, is judged here (tls_cert has its own oracle)
CTX.minimum_version = ssl.TLSVersion.TLSv1  # the tls-* targets offer only old protocols / non-PFS ciphers
CTX.set_ciphers("DEFAULT@SECLEVEL=0")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def opener(proxy: str | None):
    handlers = [urllib.request.HTTPSHandler(context=CTX), NoRedirect()]
    handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {}))
    return urllib.request.build_opener(*handlers)


def fetch(op, url: str):
    """(status, headers as {lower name: [values]}, body text) or raises."""
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
    try:
        r = op.open(req, timeout=20)
    except urllib.error.HTTPError as e:
        r = e
    body = r.read(CAP) if r.fp else b""
    hdrs: dict[str, list[str]] = {}
    for k, v in r.headers.items():
        hdrs.setdefault(k.lower(), []).append(v)
    return r.status if hasattr(r, "status") else r.code, hdrs, body.decode("utf-8", "replace")


def follow(op, url: str, hops: int = 5):
    """The home page as a browser ends up on it (same-origin redirects only)."""
    base = urllib.parse.urlsplit(url)
    for _ in range(hops):
        st, h, b = fetch(op, url)
        loc = (h.get("location") or [""])[0]
        if st in (301, 302, 303, 307, 308) and loc:
            nxt = urllib.parse.urljoin(url, loc)
            n = urllib.parse.urlsplit(nxt)
            if (n.hostname, n.port) == (base.hostname, base.port) or n.hostname == base.hostname:
                url = nxt
                continue
        return url, st, h, b
    return url, st, h, b


class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title, self.h1s, self.ids, self.classes, self.scripts = "", [], set(), set(), []
        self._in, self._h1, self._h1cls = None, [], []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids.add(a["id"])
        for c in (a.get("class") or "").split():
            self.classes.add(c)
        if tag == "script":
            self.scripts.append(a.get("src") or "")
        if tag in ("title", "h1"):
            self._in = tag
            if tag == "h1":
                self._h1, self._h1cls = [], (a.get("class") or "").split()

    def handle_endtag(self, tag):
        if tag == self._in:
            if tag == "h1":
                self.h1s.append((" ".join("".join(self._h1).split()), self._h1cls))
            self._in = None

    def handle_data(self, data):
        if self._in == "title":
            self.title += data
        elif self._in == "h1":
            self._h1.append(data)


def parse(body: str) -> Page:
    p = Page()
    try:
        p.feed(body)
    except Exception:  # noqa: BLE001 - malformed pages still yield what was parsed
        pass
    p.title = " ".join(p.title.split())
    return p


def text_of(body: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", " ", body))


def debug_framework(body: str) -> str | None:
    p, txt = parse(body), text_of(body)
    flat = " ".join(txt.split())
    if "DEBUG = True" in flat and "Django settings file" in flat:
        return "Django"
    if "window.ignite" in body or any("ignition" in s.lower() for s in p.scripts if s):
        if "laravel" in body.lower():
            return "Laravel"
    if p.title.startswith("Action Controller: Exception caught") or "Rails.root:" in flat:
        return "Ruby on Rails"
    if p.title.endswith("// Werkzeug Debugger") or "?__debugger__=yes" in body:
        return "Flask (Werkzeug)"
    if any(t == "An unhandled exception occurred while processing the request." for t, _ in p.h1s) and "stackpage" in p.ids:
        return "ASP.NET Core"
    if any(t.endswith("Symfony Exception") and "logo" in c for t, c in p.h1s) and "exception-message-wrapper" in p.classes:
        return "Symfony"
    return None


GO_HEADER = re.compile(r"^goroutine \d+ \[[^\]]+\]:$")


def stack_trace(body: str) -> str | None:
    txt = text_of(body)
    lines = txt.replace("\r\n", "\n").split("\n")
    for i, ln in enumerate(lines):
        s = ln.strip()
        if s == "Traceback (most recent call last):" and i + 1 < len(lines) and lines[i + 1].strip().startswith('File "'):
            return "python"
        if re.fullmatch(r"at [\w$.]+\([\w$]+\.java:\d+\)", s):
            return "java"
        if re.fullmatch(r"at \S.*\) in .+:line \d+", s):
            return ".net"
        if re.fullmatch(r"at .*\((?:/|[A-Za-z]:\\).+\.(?:js|mjs|cjs|ts):\d+:\d+\)", s) and ln[:1].isspace():
            return "node"
        if re.search(r"\.rb:\d+:in [`']", s):
            return "ruby"
        if GO_HEADER.match(s) and i + 2 < len(lines) and lines[i + 1].rstrip().endswith(")") \
                and lines[i + 2].startswith("\t") and re.search(r"\.go:\d+", lines[i + 2]):  # fmt: skip
            return "go"
    flat = " ".join(txt.split())
    if re.search(r"Server Error in '[^']*' Application", flat):
        return ".net"
    if re.search(r"\b(?:Fatal error|Parse error|Warning|Notice|Uncaught \w+)\s*:.{0,800}? on line \d+", flat, re.I):
        return "php"
    return None


def listing(body: str) -> bool:
    p = parse(body)
    if p.title.startswith("Index of /") or p.title.startswith("Directory listing for /"):
        return True
    if any(t.startswith("Index of /") for t, _ in p.h1s):
        return True
    return "[To Parent Directory]" in text_of(body)


def private_ips(value: str, host: str) -> list[str]:
    out = []
    cands = re.findall(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d]|\.\d)", value)
    cands += [m.replace("-", ".") for m in re.findall(r"\bip-(\d{1,3}(?:-\d{1,3}){3})\b", value)]
    for c in cands:
        try:
            ip = ipaddress.IPv4Address(c)  # rejects leading zeros and octets > 255
        except ValueError:
            continue
        if any(ip in n for n in RFC1918) and str(ip) != host:
            out.append(str(ip))
    return out


def own(origin: str, missing: str):
    op, notes, keys = opener(None), [], set()
    host = urllib.parse.urlsplit(origin).hostname or ""
    try:
        home_url, hst, hh, hb = follow(op, origin + "/")
        mst, mh, mb = fetch(op, origin + missing)
    except Exception as e:  # noqa: BLE001
        return None, [f"fetch failed (infoleak): {type(e).__name__}: {e}"]
    server = (hh.get("server") or [""])[0].strip()
    if server and re.search(r"[A-Za-z][\w.\-]*/\d|\d+\.\d+", server):
        keys.add("server_version_disclosed")
        notes.append(f"Server: {server}")
    for name in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        v = (hh.get(name) or [""])[0].strip()
        if v and re.search(r"\d", v):
            keys.add("framework_version_disclosed")
            notes.append(f"{name}: {v}")
    for h in (hh, mh):
        for name in ADDRESS_HEADERS:
            for v in h.get(name, []):
                ips = private_ips(v, host)
                if ips:
                    keys.add("internal_ip_disclosed")
                    notes.append(f"{name}: {v[:120]} -> {ips[0]}")
    for label, body in (("missing path", mb), ("home page", hb)):
        fw = debug_framework(body)
        if fw:
            keys.add("debug_mode_enabled")
            notes.append(f"{label}: {fw} debug page")
            break
        st = stack_trace(body)
        if st:
            keys.add("stack_trace_exposed")
            notes.append(f"{label}: {st} stack trace")
            break
    for path in ["/", *FOLDERS]:
        try:
            st, _, b = (hst, hh, hb) if path == "/" and home_url == origin + "/" else fetch(op, origin + path)
        except Exception as e:  # noqa: BLE001
            notes.append(f"{path}: {type(e).__name__}")
            continue
        if st == 200 and listing(b) and b != mb:
            keys.add("directory_listing_enabled")
            notes.append(f"{path}: directory listing")
            break
    return keys, notes


def zap_api(zap: str, path: str, **q) -> dict:
    url = f"{zap}/JSON/{path}/?" + urllib.parse.urlencode(q)
    with urllib.request.urlopen(urllib.request.Request(url), timeout=60) as r:
        return json.load(r)


# The passive rules this oracle reads (mapped or noted below); every other rule is
# switched off so ZAP's queue drains in time on a few thousand records.
ZAP_RULES = "2,10023,10033,10036,10037,10061,90022"


def zap_rules(zap: str) -> None:
    zap_api(zap, "pscan/action/disableAllScanners")
    zap_api(zap, "pscan/action/enableScanners", ids=ZAP_RULES)


def zap_drain(zap: str) -> None:
    start, last = time.time(), 0.0
    while (left := int(zap_api(zap, "pscan/view/recordsToScan")["recordsToScan"])) > 0:
        now = time.time()
        if now - start > 1200:
            raise SystemExit(f"ZAP passive scan did not drain within 1200s ({left} records left)")
        if now - last > 60:
            print(f"zap: {left} records left to scan", file=sys.stderr)
            last = now
        time.sleep(2)


def zap_fetch(origin: str, missing: str, zap: str) -> str | None:
    op = opener(zap)
    try:
        follow(op, origin + "/")
        fetch(op, origin + missing)
        for p in FOLDERS:
            fetch(op, origin + p)
    except Exception as e:  # noqa: BLE001
        return f"zap: fetch through ZAP failed ({type(e).__name__}); ZAP rules not applied"
    return None


def zap_keys(origin: str, zap: str):
    keys, notes = set(), []
    alerts = zap_api(zap, "core/view/alerts", baseurl=origin + "/", start=0, count=5000)["alerts"]
    for a in alerts:
        url, pid, ref, ev = a.get("url", ""), str(a.get("pluginId")), a.get("alertRef", ""), a.get("evidence", "")
        path = urllib.parse.urlsplit(url).path or "/"
        if pid == "10036" and ref == "10036-2" and path == "/":
            keys.add("server_version_disclosed")
        elif pid == "10037" and path == "/" and re.search(r"\d", ev.split(":", 1)[-1]):
            keys.add("framework_version_disclosed")
        elif pid == "10061" and path == "/" and re.search(r"\d", ev):
            keys.add("framework_version_disclosed")
        elif pid == "10033" and path in FOLDERS:
            keys.add("directory_listing_enabled")
        elif pid in ("2", "90022", "10023", "10036", "10037", "10061", "10033"):
            notes.append(f"zap {pid} (not mapped) at {path}: {ev[:80]}")
            continue
        else:
            continue
        notes.append(f"zap {pid} at {path}: {ev[:80]}")
    return keys, notes


def main() -> int:
    origins = [o.rstrip("/") for o in sys.argv[1:]]
    zap = os.environ.get("ZAP_PROXY", "").rstrip("/")
    missing = f"/guardhub-oracle-missing-{uuid.uuid4().hex[:12]}"
    out: dict[str, dict] = {}
    with ThreadPoolExecutor(8) as pool:
        mine = dict(zip(origins, pool.map(lambda o: own(o, missing), origins)))
    zap_notes: dict[str, list[str]] = {o: [] for o in origins}
    if zap:
        zap_rules(zap)
        with ThreadPoolExecutor(4) as pool:
            for o, n in zip(origins, pool.map(lambda o: zap_fetch(o, missing, zap), origins)):
                if n:
                    zap_notes[o].append(n)
        zap_drain(zap)
    for o in origins:
        keys, notes = mine[o]
        if keys is None:
            out[o] = {"info_keys": [], "notes": notes}
            continue
        if zap and not zap_notes[o]:
            zk, zn = zap_keys(o, zap)
            for k in sorted(zk - keys):
                zn.append(f"zap-only: {k}")
            keys |= zk
            notes += zn
        elif not zap:
            notes.append("zap: not run (ZAP_PROXY unset)")
        out[o] = {"info_keys": sorted(keys), "notes": notes + zap_notes[o]}
    json.dump(out, sys.stdout, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
