"""Independent ground truth for exposed_files (CI's header-truth job, via oracles/headers/run.sh).

    python3 oracle_files.py ORIGIN [ORIGIN ...]   -> JSON on stdout: {origin: {file_keys, notes}}

Nothing here shares code with the scanner:
  - each path of the documented list (docs/checks/exposed_files.md) is fetched with curl
    (certificate checks off: content, not TLS, is judged here), following at most 3 same-host
    redirects as the documented rule says (a cross-host redirect is never followed);
  - file types come from libmagic (`file`): "PHP script", "gzip compressed data", "Zip archive
    data", "Apple Desktop Services Store", "SQLite 3.x database";
  - a dump counts only with data rows (INSERT INTO / COPY ... FROM stdin), after zcat for .gz;
  - source maps are found with Python's HTML parser on the home page (the first 5 same-origin
    scripts and the first 2 same-origin stylesheets), then the map's JSON read whole (never capped
    like the scanner's read); an asset without a reference is tried at its own address + ".map",
    and a script's inline data: map is decoded with Python's base64 module;
  - default pages: the stock welcome page titles of the web servers;
  - version control: a Subversion working-copy db (.svn/wc.db, SQLite by libmagic) or a Mercurial
    requirements file (.hg/requires, its format keywords);
  - API docs: an OpenAPI/Swagger spec (its "openapi"/"swagger" JSON key) or a Swagger-UI/ReDoc page;
  - CI/CD: a GitLab/Travis/CircleCI/Jenkins/Bitbucket pipeline file, by keywords unique to each;
  - phpinfo: the phpinfo() output signature (its title, or "PHP Version" + "Zend Engine").
A path whose body equals the answer for a path that cannot exist (soft 404) never counts.
A key is "<key>:<path>" (compare.py matches it with the expectation's location path).
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import re
import subprocess
import sys
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

DUMPS = ["/backup.sql", "/dump.sql", "/db.sql", "/database.sql", "/backup.sql.gz", "/db.sql.gz"]
SOURCES = ["/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.save", "/wp-config.php.old",
           "/config.php.bak", "/index.php.bak", "/index.php~"]
ARCHIVES = ["/backup.zip", "/backup.tar.gz", "/site.zip", "/www.zip"]
VCS = [("/.svn/wc.db", "Subversion"), ("/.hg/requires", "Mercurial")]
APIDOCS = ["/swagger.json", "/openapi.json", "/api-docs", "/swagger-ui.html"]
CICONFIG = ["/.gitlab-ci.yml", "/.travis.yml", "/.circleci/config.yml", "/Jenkinsfile",
            "/bitbucket-pipelines.yml"]
PHPINFO = ["/phpinfo.php", "/info.php"]
HG_REQS = {"revlogv1", "revlogv2", "dotencode", "fncache", "generaldelta", "sparserevlog",
           "treemanifest", "store", "share-safe", "revlog-compression-zstd", "persistent-nodemap",
           "exp-sparse", "manifestv2", "lz4revlog"}
HG_TOKEN = re.compile(r"^[a-z][a-z0-9._-]*$")
OPENAPI_VER = re.compile(r"^[23]\.\d")
DEFAULT_TITLES = {
    "Welcome to nginx!": "nginx",
    "Apache2 Ubuntu Default Page: It works": "Apache (Ubuntu)",
    "Apache2 Debian Default Page: It works": "Apache (Debian)",
    "IIS Windows Server": "IIS",
    "Caddy works!": "Caddy",
}
CAP = 256 * 1024
MAP_CAP = 256 * 1024 * 1024  # source maps are read whole: real bundles' maps are megabytes, and the
# scanner judges one past its own 16 MiB on what it read, which the oracle must check against the whole map


def same_host_hop(src: str, dst: str) -> bool:
    """The documented redirect rule (docs/checks/exposed_files.md: never a cross-host redirect):
    same hostname; same scheme and port, or an http->https upgrade; never a downgrade."""
    a, b = urlparse(src), urlparse(dst)
    if b.scheme not in ("http", "https") or (a.hostname or "").lower() != (b.hostname or "").lower():
        return False
    if a.scheme == "https" and b.scheme == "http":
        return False
    port = lambda u: u.port or (443 if u.scheme == "https" else 80)  # noqa: E731
    if a.scheme == b.scheme:
        return port(a) == port(b)
    return b.port in (None, 443) or b.port == a.port


def fetch(url: str, cap: int = CAP) -> tuple[int, str, bytes, str]:
    """(status, content type, body up to `cap`, final URL), following at most 3 same-host
    redirects; a cross-host redirect is returned as is. Status 0 on failure."""
    for _ in range(4):
        out = subprocess.run(["curl", "-sS", "-k", "--max-time", "15", "-o", "/tmp/body",
                              "-w", "%{http_code} %{redirect_url} %{content_type}", url],
                             capture_output=True, text=True)
        if out.returncode not in (0, 23, 63):
            return 0, "", b"", url
        code, _, rest = out.stdout.partition(" ")
        loc, _, ctype = rest.partition(" ")
        with open("/tmp/body", "rb") as f:
            body = f.read(cap)
        st = int(code or 0)
        if st in (301, 302, 303, 307, 308) and loc and same_host_hop(url, loc):
            url = loc
            continue
        return st, ctype, body, url
    return 0, "", b"", url


def magic(body: bytes) -> str:
    return subprocess.run(["file", "-b", "-"], input=body, capture_output=True).stdout.decode().strip()


def looks_html(body: bytes) -> bool:
    return re.search(rb"(?i)<!doctype html|<html[\s>]|<head[\s>]|<body[\s>]", body[:2048]) is not None


def is_hg_requires(body: bytes) -> bool:
    """A Mercurial .hg/requires: lowercase format tokens, one per line, at least one known."""
    if looks_html(body):
        return False
    lines = [ln.strip() for ln in body.decode("utf-8", "replace").splitlines() if ln.strip()]
    return bool(lines) and all(HG_TOKEN.match(ln) for ln in lines) and any(ln in HG_REQS for ln in lines)


def api_doc_kind(body: bytes) -> str | None:
    """An OpenAPI/Swagger spec (its version key) or a Swagger-UI/ReDoc HTML page."""
    try:
        spec = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        spec = None
    if isinstance(spec, dict):
        if isinstance(spec.get("openapi"), str) and OPENAPI_VER.match(spec["openapi"]):
            return f"OpenAPI {spec['openapi']}"
        if isinstance(spec.get("swagger"), str) and OPENAPI_VER.match(spec["swagger"]):
            return f"Swagger {spec['swagger']}"
    low = body.lower()
    if b"swaggeruibundle(" in low or b"swagger-ui-bundle" in low:
        return "Swagger UI"
    if b"redoc.standalone.js" in low or b"<redoc " in low:
        return "ReDoc"
    return None


def is_phpinfo(body: bytes) -> bool:
    low = body.lower()
    return b"<title>phpinfo()" in low or (b"php version" in low and b"zend engine" in low)


# Per-CI matchers: each needs tokens unique to that system (never 200 alone, never HTML).
_CI = {
    "/.gitlab-ci.yml": lambda t: bool(re.search(r"(?m)^\s*(?:stages|before_script|after_script)\s*:", t)
                                      or re.search(r"(?m)^\s+script\s*:", t)),
    "/.travis.yml": lambda t: bool(re.search(r"(?m)^language\s*:", t)
                                   and re.search(r"(?m)^\s*(?:dist|jobs|matrix|install|script|before_install|addons)\s*:", t)),
    "/.circleci/config.yml": lambda t: bool(re.search(r"(?m)^version\s*:", t) and re.search(r"(?m)^jobs\s*:", t)
                                            and re.search(r"(?m)^(?:workflows|orbs)\s*:", t)),
    "/Jenkinsfile": lambda t: bool((re.search(r"pipeline\s*\{", t) and re.search(r"stages\s*\{", t))
                                   or (re.search(r"node\s*(?:\([^)]*\)\s*)?\{", t) and re.search(r"stage\s*\(", t))),
    "/bitbucket-pipelines.yml": lambda t: bool(re.search(r"(?m)^pipelines\s*:", t)
                                               and re.search(r"(?m)^\s*-?\s*step\s*:", t)),
}


class Scripts(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.src: list[str] = []
        self.css: list[str] = []  # <link rel="stylesheet" href>
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            for k, v in attrs:
                if k == "src" and v:
                    self.src.append(v)
        if tag == "link":
            a = {k: (v or "") for k, v in attrs}
            if "stylesheet" in a.get("rel", "").lower().split() and a.get("href", "").strip():
                self.css.append(a["href"].strip())
        self._in_title = tag == "title"

    def handle_endtag(self, tag):
        self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def same_origin(base: str, ref: str) -> str | None:
    u = urljoin(base, ref.strip())
    a, b = urlparse(base), urlparse(u)
    return u.split("#")[0] if (a.scheme, a.netloc.lower()) == (b.scheme, b.netloc.lower()) else None


def truth(origin: str) -> dict:
    keys, notes = [], []
    st, _, base, _ = fetch(origin + "/guardhub-oracle-404-probe-31b7")
    base_sig = (st, hashlib.sha256(base).hexdigest()) if base else None

    def hit(path: str):
        code, ctype, body, _ = fetch(origin + path)
        if code != 200 or not body or (code, hashlib.sha256(body).hexdigest()) == base_sig:
            return None
        return ctype, body

    root_code, _, root, root_url = fetch(origin + "/")
    if root_code == 0:
        return {"file_keys": [], "notes": [f"fetch failed: {origin}/"]}
    notes.append(f"GET / -> {root_code}" + (f" (after same-host redirects: {urlparse(root_url).path})" if root_url != origin + "/" else ""))
    for p in DUMPS:
        r = hit(p)
        if not r:
            continue
        body, m = r[1], magic(r[1])
        if p.endswith(".gz"):
            if not m.startswith("gzip compressed data"):
                notes.append(f"{p}: libmagic '{m[:60]}' (not gzip)")
                continue
            try:
                body = gzip.GzipFile(fileobj=__import__("io").BytesIO(body)).read(CAP)
            except (OSError, EOFError):
                body = b""
        text = body.decode("utf-8", "replace")
        data = re.search(r"(?im)^\s*INSERT INTO\b|^\s*COPY\s+\S+.*\bFROM stdin;", text)
        header = re.search(r"(?im)^-- (MySQL|MariaDB) dump|^-- PostgreSQL database dump|^\s*CREATE TABLE\b", text)
        notes.append(f"{p}: libmagic '{m[:60]}', dump header={bool(header)}, data rows={bool(data)}")
        if header and data:
            keys.append(f"database_dump_exposed:{p}")
    for p in SOURCES:
        r = hit(p)
        if not r:
            continue
        m = magic(r[1])
        notes.append(f"{p}: libmagic '{m[:60]}'")
        if m.startswith("PHP script"):
            keys.append(f"source_backup_exposed:{p}")
    for p in ARCHIVES:
        r = hit(p)
        if not r:
            continue
        m = magic(r[1])
        notes.append(f"{p}: libmagic '{m[:60]}'")
        if m.startswith(("gzip compressed data", "Zip archive data")):
            keys.append(f"archive_backup_exposed:{p}")
    r = hit("/.DS_Store")
    if r:
        m = magic(r[1])
        notes.append(f"/.DS_Store: libmagic '{m[:60]}'")
        if m.startswith("Apple Desktop Services Store"):
            keys.append("ds_store_exposed:/.DS_Store")
    for p, system in VCS:
        r = hit(p)
        if not r:
            continue
        if p.endswith("wc.db"):
            m = magic(r[1])
            notes.append(f"{p}: libmagic '{m[:60]}'")
            if m.startswith("SQLite 3.x database"):
                keys.append(f"vcs_metadata_exposed:{p}")
        elif is_hg_requires(r[1]):
            notes.append(f"{p}: {system} repository requirements")
            keys.append(f"vcs_metadata_exposed:{p}")
    for p in APIDOCS:
        r = hit(p)
        if not r:
            continue
        kind = api_doc_kind(r[1])
        notes.append(f"{p}: api-doc kind={kind}")
        if kind:
            keys.append(f"api_docs_exposed:{p}")
    for p in CICONFIG:
        r = hit(p)
        if not r:
            continue
        text = r[1].decode("utf-8", "replace")
        ok = not looks_html(r[1]) and _CI[p](text)
        notes.append(f"{p}: ci-config match={ok}")
        if ok:
            keys.append(f"ci_config_exposed:{p}")
    for p in PHPINFO:
        r = hit(p)
        if not r:
            continue
        ok = is_phpinfo(r[1])
        notes.append(f"{p}: phpinfo signature={ok}")
        if ok:
            keys.append(f"phpinfo_exposed:{p}")
    if root_code == 200:
        page = Scripts()
        page.feed(root.decode("utf-8", "replace"))
        title = page.title.strip()
        if title in DEFAULT_TITLES:
            keys.append("default_page_exposed:/")
            notes.append(f"home page title '{title}' ({DEFAULT_TITLES[title]} stock page)")
        # source_maps' documented reach: the first 5 same-origin scripts (external, inline data: and
        # guessed <script>.map maps) and the first 2 same-origin stylesheets (external and guessed maps)
        assets = [(s, False) for s in [s for s in (same_origin(root_url, s) for s in page.src) if s][:5]]
        assets += [(s, True) for s in [s for s in (same_origin(root_url, s) for s in page.css) if s][:2]]
        for src, css in assets:
            code, _, body, _ = fetch(src, MAP_CAP)  # read whole: an inline map is judged on all of it
            if code != 200 or (code, hashlib.sha256(body).hexdigest()) == base_sig:
                continue
            text = body.decode("utf-8", "replace")
            ref_re = r"(?m)^[ \t]*/\*[#@] sourceMappingURL=([^\s'\"*]+)\s*\*/\s*$" if css else r"(?m)^[ \t]*//[#@] sourceMappingURL=(\S+)\s*$"
            refs = re.findall(ref_re, text[-4096:])
            if not css and (not refs or refs[-1].startswith("data:")):
                inline = re.findall(r"(?m)^[ \t]*//[#@] sourceMappingURL=data:application/json(?:;charset=[A-Za-z0-9_-]+)?;base64,([A-Za-z0-9+/]*={0,2})[ \t]*\r?$", text)
                if inline:
                    try:
                        sm = json.loads(base64.b64decode(inline[-1], validate=True))
                    except ValueError:
                        sm = None
                    if isinstance(sm, dict):
                        embedded = [c for c in (sm.get("sourcesContent") or []) if isinstance(c, str) and c.strip()]
                        notes.append(f"{urlparse(src).path}: inline data: map, version {sm.get('version')}, {len(sm.get('sources') or [])} sources, {len(embedded)} embedded")
                        if sm.get("version") == 3 and sm.get("sources") and embedded:
                            keys.append(f"source_map_exposed:{urlparse(src).path}")
                            continue
            if refs and refs[-1].startswith("data:"):
                continue
            if refs:
                mp = same_origin(src, refs[-1])
            else:  # no reference: the documented fallback, the asset's own address + ".map"
                u = urlparse(src)
                mp = u._replace(query="", fragment="", path=u.path + ".map").geturl() if u.path.lower().endswith(".css" if css else ".js") else None
            if not mp:
                continue
            code, _, raw, _ = fetch(mp, MAP_CAP)  # the whole map: the oracle is not capped like the scanner
            if not raw or (code, hashlib.sha256(raw).hexdigest()) == base_sig:
                continue
            try:
                sm = json.loads(raw)
            except ValueError:
                notes.append(f"{urlparse(mp).path}: HTTP {code}, not JSON ({len(raw)} bytes{', the oracle cap' if len(raw) >= MAP_CAP else ''})")
                continue
            if not isinstance(sm, dict):
                continue
            embedded = [c for c in (sm.get("sourcesContent") or []) if isinstance(c, str) and c.strip()]
            notes.append(f"{urlparse(mp).path}: HTTP {code}, version {sm.get('version')}, {len(sm.get('sources') or [])} sources, {len(embedded)} embedded")
            if code == 200 and sm.get("version") == 3 and sm.get("sources") and embedded:
                keys.append(f"source_map_exposed:{urlparse(mp).path}")
    return {"file_keys": sorted(set(keys)), "notes": notes}


if __name__ == "__main__":
    print(json.dumps({o: truth(o.rstrip("/")) for o in sys.argv[1:]}, indent=1))
