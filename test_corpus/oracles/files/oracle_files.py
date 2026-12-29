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
  - secret files (formerly the exposed_env check, merged into exposed_files): a dotenv file at
    /.env, .env.local, .env.production or .env.backup (a non-HTML body whose non-comment lines are
    mostly NAME=value assignments), the Git directory (the first of .git/HEAD as a ref or object
    id, .git/config with a [core] section read by configparser, .git/index named "Git index" by
    libmagic) and /.aws/credentials (configparser: a section with aws_access_key_id);
  - version control: a Subversion working-copy db (.svn/wc.db, SQLite by libmagic) or a Mercurial
    requirements file (.hg/requires, its format keywords);
  - API docs: an OpenAPI/Swagger spec (its "openapi"/"swagger" JSON key) or a Swagger-UI/ReDoc page;
  - CI/CD: a GitLab/Travis/CircleCI/Jenkins/Bitbucket pipeline file, by keywords unique to each;
  - phpinfo: the phpinfo() output signature (its title, or "PHP Version" + "Zend Engine");
  - the second list (exposed_files_more.go), each judged its own way: libmagic for SQLite (with its
    "database pages" count), tar, RAR, 7-Zip and Vim swap files; PyYAML for Compose, Rails,
    OpenAPI YAML and the CI files; ElementTree for web.config and the JetBrains files; json for
    appsettings and the editor deployment files; datetime.strptime on every log line's timestamp.
A path whose body equals the answer for a path that cannot exist (soft 404) never counts.
A key is "<key>:<path>" (compare.py matches it with the expectation's location path).
"""

from __future__ import annotations

import base64
import configparser
import gzip
import hashlib
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import yaml

DUMPS = ["/backup.sql", "/dump.sql", "/db.sql", "/database.sql", "/backup.sql.gz", "/db.sql.gz"]
SOURCES = ["/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.save", "/wp-config.php.old",
           "/config.php.bak", "/index.php.bak", "/index.php~"]
ARCHIVES = ["/backup.zip", "/backup.tar.gz", "/site.zip", "/www.zip"]
VCS = [("/.svn/wc.db", "Subversion"), ("/.hg/requires", "Mercurial")]
DOTENV = ["/.env", "/.env.local", "/.env.production", "/.env.backup"]
DOTENV_LINE = re.compile(r"^(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*\S")
GIT_HEAD = re.compile(r"^(?:ref: refs/\S+|[0-9a-f]{40})$")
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


def ini(body: bytes) -> configparser.ConfigParser | None:
    """The body read as an INI file (Git config, AWS credentials), None when it is not one."""
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    try:
        cp.read_string(body.decode("utf-8", "replace"))
    except configparser.Error:
        return None
    return cp


def is_dotenv(body: bytes) -> int:
    """The number of assignments when the body is a dotenv file, else 0."""
    if looks_html(body):
        return 0
    yes = no = 0
    for ln in body.decode("utf-8", "replace").splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        if DOTENV_LINE.match(ln):
            yes += 1
        else:
            no += 1
    return yes if yes and yes >= no else 0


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


# ---- the second list: (path, key, judge) ; judge(body) -> label or None ----
def _yaml(body: bytes):
    if looks_html(body):
        return None
    try:
        return yaml.safe_load(body.decode("utf-8", "replace"))
    except yaml.YAMLError:
        return None


def j_sqlite(body: bytes):
    m = magic(body)
    pages = re.search(r"database pages (\d+)", m)
    return "SQLite" if m.startswith("SQLite 3.x database") and pages and int(pages.group(1)) >= 2 else None


def j_php_backup(body: bytes):
    m = magic(body)
    if m.startswith("PHP script"):
        return "PHP"
    if m.startswith("Vim swap file") and b"<?php" in body:
        return "Vim swap"
    return None


def j_archive(body: bytes):
    m = magic(body)
    return m if m.startswith(("POSIX tar archive", "RAR archive data", "7-zip archive data", "gzip compressed data", "Zip archive data")) else None


def j_bzr(body: bytes):
    first = body.split(b"\n", 1)[0].decode("utf-8", "replace")
    return "Bazaar" if re.fullmatch(r"Bazaar(-NG)? (meta directory|branch), format \d+", first) else None


def j_svn_entries(body: bytes):
    if looks_html(body):
        return None
    lines = body.decode("utf-8", "replace").split("\n")
    if len(lines) < 5 or lines[0].strip() not in ("8", "9", "10") or lines[2].strip() != "dir":
        return None
    urls = [ln for ln in lines[3:8] if urlparse(ln.strip()).scheme in ("http", "https", "svn", "svn+ssh", "file") and urlparse(ln.strip()).path]
    return "Subversion" if urls else None


def j_cvs(body: bytes):
    if looks_html(body):
        return None
    lines = [ln.rstrip("\r") for ln in body.decode("utf-8", "replace").rstrip("\n").split("\n")]
    files = 0
    for ln in lines:
        if ln == "D":
            continue
        parts = ln.split("/")
        if len(parts) != 6 or parts[0] not in ("", "D") or not parts[1]:
            return None
        files += parts[0] == ""
    return "CVS" if files else None


def j_webconfig(body: bytes):
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None
    known = {"system.webServer", "system.web", "appSettings", "connectionStrings"}
    return "web.config" if root.tag == "configuration" and any(c.tag in known for c in root) else None


def j_compose(body: bytes):
    d = _yaml(body)
    svcs = d.get("services") if isinstance(d, dict) else None
    ok = isinstance(svcs, dict) and any(isinstance(v, dict) and ("image" in v or "build" in v) for v in svcs.values())
    return "Docker Compose" if ok else None


def j_dockerfile(body: bytes):
    if looks_html(body):
        return None
    instr = [ln.split(None, 1) for ln in body.decode("utf-8", "replace").splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    words = [p[0].upper() for p in instr if len(p) == 2]
    known = {"RUN", "COPY", "ADD", "CMD", "ENTRYPOINT", "WORKDIR", "EXPOSE", "ENV", "USER", "ARG"}
    return "Dockerfile" if "FROM" in words and any(w in known for w in words) else None


def j_railsdb(body: bytes):
    d = _yaml(body)
    ok = isinstance(d, dict) and any(isinstance(v, dict) and "adapter" in v for v in d.values())
    return "Rails database.yml" if ok else None


def j_appsettings(body: bytes):
    try:
        d = json.loads(body.decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(d, dict):
        return None
    if isinstance(d.get("ConnectionStrings"), dict):
        return ".NET appsettings"
    lg = d.get("Logging")
    return ".NET appsettings" if isinstance(lg, dict) and isinstance(lg.get("LogLevel"), dict) and lg["LogLevel"] else None


def _idea(body: bytes):
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None
    return root if root.tag == "project" and root.get("version") else None


def j_idea_ds(body: bytes):
    root = _idea(body)
    return "JetBrains data sources" if root is not None and any(c.tag == "component" and c.get("name") == "DataSourceManagerImpl" for c in root) else None


def j_idea_ws(body: bytes):
    root = _idea(body)
    return "workspace" if root is not None and any(c.tag == "component" and c.get("name") for c in root) else None


def _jsonc(body: bytes):
    """JSON with // comments and trailing commas (Sublime's settings files)."""
    text = re.sub(r"(?m)^\s*//.*$", "", body.decode("utf-8", "replace"))
    text = re.sub(r",(\s*[}\]])", r"\1", text)
    try:
        d = json.loads(text)
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


def j_deploy(body: bytes):
    d = _jsonc(body)
    if not d or not d.get("host"):
        return None
    if d.get("type") in ("sftp", "ftp", "ftps") and d.get("user") and "remote_path" in d:
        return "Sublime SFTP"
    if d.get("protocol") in ("sftp", "ftp", "ftps") and d.get("username") and "remotePath" in d:
        return "VS Code SFTP"
    if d.get("protocol") in ("sftp", "ftp", "ftps") and d.get("user") and "remote" in d:
        return "Atom remote-ftp"
    return None


def _ts(s: str, *fmts: str) -> bool:
    for f in fmts:
        try:
            datetime.strptime(s, f)
            return True
        except ValueError:
            pass
    return False


LEVELS = {"debug", "info", "notice", "warn", "warning", "error", "crit", "critical", "alert", "emerg", "emergency"}


def _log_line(ln: str):
    """The log format of one line, read by its parts (timestamps through strptime), or None."""
    if ln.startswith("[") and "]" in ln:
        stamp, rest = ln[1:].split("]", 1)
        rest = rest.lstrip()
        m = re.match(r"([A-Za-z0-9_-]+)\.([A-Z]+): ", rest)
        if m and m.group(2).lower() in LEVELS and _ts(stamp[:19].replace("T", " "), "%Y-%m-%d %H:%M:%S"):
            return "Laravel"
        if rest.startswith("PHP ") and _ts(stamp.split(" ")[0] + " " + stamp.split(" ")[1] if " " in stamp else stamp, "%d-%b-%Y %H:%M:%S"):
            return "PHP error log"
        lvl = re.match(r"\[(?:[a-z_]+:)?([a-z]+\d?)\] ", rest)
        if lvl and (lvl.group(1) in LEVELS or lvl.group(1).startswith("trace")) and _ts(re.sub(r"\.\d+", "", stamp), "%a %b %d %H:%M:%S %Y"):
            return "Apache error log"
    m = re.match(r"(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[([a-z]+)\] \d+#\d+: ", ln)
    if m and m.group(2) in LEVELS and _ts(m.group(1), "%Y/%m/%d %H:%M:%S"):
        return "nginx error log"
    m = re.match(r'\S+ \S+ \S+ \[([^\]]+)\] "([A-Z]+) \S+ HTTP/[\d.]+" (\d{3}) (\d+|-)', ln)
    if m and _ts(m.group(1), "%d/%b/%Y:%H:%M:%S %z") and m.group(2) in {"GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"}:
        return "access log"
    m = re.match(r'Started ([A-Z]+) "\S+" for \S+ at (\S+ \S+)', ln)
    if m and _ts(m.group(2), "%Y-%m-%d %H:%M:%S"):
        return "Rails"
    return None


def j_log(body: bytes):
    if looks_html(body):
        return None
    text = body[:64 * 1024].decode("utf-8", "replace").replace("\r\n", "\n")
    lines = text.split("\n")
    sections = [ln.rstrip() for ln in lines if ln and not ln.startswith(" ")]
    if sections[:1] == ["Arguments:"] and "Yarn version:" in sections:
        return "Yarn"
    if lines[0] in ("0 info it worked if it ends with ok",) or lines[0].startswith("0 verbose cli "):
        nums = [ln.split(" ", 2) for ln in lines if ln]
        if len(nums) >= 2 and all(len(p) == 3 and p[0].isdigit() for p in nums[:2]):
            return "npm debug log"
    counts: dict[str, int] = {}
    for ln in lines:
        f = _log_line(ln)
        if f:
            counts[f] = counts.get(f, 0) + 1
    best = [f for f, n in counts.items() if n >= 2]
    return best[0] if best else None


def j_phpinfo(body: bytes):
    return "phpinfo" if is_phpinfo(body) else None


def j_apidoc(body: bytes):
    k = api_doc_kind(body)
    if k:
        return k
    d = _yaml(body)
    if isinstance(d, dict) and isinstance(d.get("paths"), dict):
        if str(d.get("openapi", "")).startswith("3."):
            return "OpenAPI YAML"
        if str(d.get("swagger", "")).startswith("2."):
            return "Swagger YAML"
    return None


def _ci(fn):
    def judge(body: bytes):
        d = _yaml(body)
        return "ci" if isinstance(d, dict) and fn(d) else None
    return judge


def _gh(d):
    on = d.get("on", d.get(True))  # YAML 1.1 reads a bare `on` key as true
    jobs = d.get("jobs")
    return on is not None and isinstance(jobs, dict) and any(isinstance(j, dict) and "runs-on" in j for j in jobs.values())


MORE = [
    ("/mysql.sql", "database_dump_exposed", None), ("/data.sql", "database_dump_exposed", None),
    ("/site.sql", "database_dump_exposed", None), ("/wordpress.sql", "database_dump_exposed", None),
    ("/backup/db.sql", "database_dump_exposed", None), ("/dump.sql.gz", "database_dump_exposed", None),
    ("/database.sql.gz", "database_dump_exposed", None),
    ("/database.sqlite", "database_file_exposed", j_sqlite), ("/database/database.sqlite", "database_file_exposed", j_sqlite),
    ("/db.sqlite", "database_file_exposed", j_sqlite), ("/db.sqlite3", "database_file_exposed", j_sqlite),
    ("/database.db", "database_file_exposed", j_sqlite),
    ("/sftp-config.json", "deploy_credentials_exposed", j_deploy), ("/.vscode/sftp.json", "deploy_credentials_exposed", j_deploy),
    ("/.ftpconfig", "deploy_credentials_exposed", j_deploy),
    ("/wp-config.php.orig", "source_backup_exposed", j_php_backup), ("/wp-config.bak", "source_backup_exposed", j_php_backup),
    ("/wp-config.txt", "source_backup_exposed", j_php_backup), ("/.wp-config.php.swp", "source_backup_exposed", j_php_backup),
    ("/config.php~", "source_backup_exposed", j_php_backup), ("/.config.php.swp", "source_backup_exposed", j_php_backup),
    ("/configuration.php.bak", "source_backup_exposed", j_php_backup), ("/configuration.php~", "source_backup_exposed", j_php_backup),
    ("/sites/default/settings.php.bak", "source_backup_exposed", j_php_backup),
    ("/backup.tar", "archive_backup_exposed", j_archive), ("/backup.tgz", "archive_backup_exposed", j_archive),
    ("/backup.rar", "archive_backup_exposed", j_archive), ("/backup.7z", "archive_backup_exposed", j_archive),
    ("/site.tar.gz", "archive_backup_exposed", j_archive), ("/html.zip", "archive_backup_exposed", j_archive),
    ("/public_html.zip", "archive_backup_exposed", j_archive), ("/web.zip", "archive_backup_exposed", j_archive),
    ("/.bzr/branch-format", "vcs_metadata_exposed", j_bzr), ("/.svn/entries", "vcs_metadata_exposed", j_svn_entries),
    ("/CVS/Entries", "vcs_metadata_exposed", j_cvs),
    ("/web.config", "config_file_exposed", j_webconfig), ("/docker-compose.yml", "config_file_exposed", j_compose),
    ("/docker-compose.yaml", "config_file_exposed", j_compose), ("/docker-compose.prod.yml", "config_file_exposed", j_compose),
    ("/Dockerfile", "config_file_exposed", j_dockerfile), ("/config/database.yml", "config_file_exposed", j_railsdb),
    ("/appsettings.json", "config_file_exposed", j_appsettings), ("/appsettings.Production.json", "config_file_exposed", j_appsettings),
    ("/.idea/dataSources.xml", "config_file_exposed", j_idea_ds),
    ("/storage/logs/laravel.log", "log_file_exposed", j_log), ("/error.log", "log_file_exposed", j_log),
    ("/error_log", "log_file_exposed", j_log), ("/logs/error.log", "log_file_exposed", j_log),
    ("/php_errors.log", "log_file_exposed", j_log), ("/debug.log", "log_file_exposed", j_log),
    ("/access.log", "log_file_exposed", j_log), ("/log/development.log", "log_file_exposed", j_log),
    ("/npm-debug.log", "log_file_exposed", j_log), ("/yarn-error.log", "log_file_exposed", j_log),
    ("/php_info.php", "phpinfo_exposed", j_phpinfo), ("/test.php", "phpinfo_exposed", j_phpinfo),
    ("/i.php", "phpinfo_exposed", j_phpinfo),
    ("/v2/api-docs", "api_docs_exposed", j_apidoc), ("/v3/api-docs", "api_docs_exposed", j_apidoc),
    ("/swagger/v1/swagger.json", "api_docs_exposed", j_apidoc), ("/api/swagger.json", "api_docs_exposed", j_apidoc),
    ("/openapi.yaml", "api_docs_exposed", j_apidoc),
    ("/azure-pipelines.yml", "ci_config_exposed", _ci(lambda d: any(k in d for k in ("trigger", "pool", "pr")) and any(k in d for k in ("steps", "stages", "jobs")))),
    ("/.drone.yml", "ci_config_exposed", _ci(lambda d: d.get("kind") == "pipeline" and isinstance(d.get("steps"), list))),
    ("/buildspec.yml", "ci_config_exposed", _ci(lambda d: str(d.get("version")) in ("0.1", "0.2") and isinstance(d.get("phases"), dict))),
    ("/cloudbuild.yaml", "ci_config_exposed", _ci(lambda d: isinstance(d.get("steps"), list) and any(isinstance(s, dict) and re.match(r"(gcr\.io|[a-z0-9-]+-docker\.pkg\.dev)/", str(s.get("name", ""))) for s in d["steps"]))),
    ("/.github/workflows/ci.yml", "ci_config_exposed", _ci(_gh)),
    ("/.idea/workspace.xml", "ide_config_exposed", j_idea_ws),
]


def dump_truth(p: str, body: bytes) -> bool:
    if p.endswith(".gz"):
        if not magic(body).startswith("gzip compressed data"):
            return False
        try:
            body = gzip.GzipFile(fileobj=__import__("io").BytesIO(body)).read(CAP)
        except (OSError, EOFError):
            return False
    text = body.decode("utf-8", "replace")
    data = re.search(r"(?im)^\s*INSERT INTO\b|^\s*COPY\s+\S+.*\bFROM stdin;", text)
    header = re.search(r"(?im)^-- (MySQL|MariaDB) dump|^-- PostgreSQL database dump|^\s*CREATE TABLE\b", text)
    return bool(header and data)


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
    for p in DOTENV:
        r = hit(p)
        if r and (n := is_dotenv(r[1])):
            notes.append(f"{p}: dotenv, {n} assignments")
            keys.append(f"env_file_exposed:{p}")
    git = None  # the documented order: HEAD, then config, then index; one Git finding
    r = hit("/.git/HEAD")
    if r and not looks_html(r[1]) and GIT_HEAD.match(r[1].decode("utf-8", "replace").strip()):
        git = "/.git/HEAD"
    if git is None:
        r = hit("/.git/config")
        cp = ini(r[1]) if r and not looks_html(r[1]) else None
        if cp is not None and cp.has_section("core"):
            git = "/.git/config"
    if git is None:
        r = hit("/.git/index")
        if r and magic(r[1]).startswith("Git index"):
            git = "/.git/index"
    if git:
        notes.append(f"Git directory: {git}")
        keys.append(f"git_repository_exposed:{git}")
    r = hit("/.aws/credentials")
    cp = ini(r[1]) if r and not looks_html(r[1]) else None
    if cp is not None and any(cp.has_option(sec, "aws_access_key_id") for sec in cp.sections()):
        notes.append("/.aws/credentials: a profile with aws_access_key_id")
        keys.append("cloud_credentials_exposed:/.aws/credentials")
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
            # evidence only: which asset led here, its size, and how (a triage aid; no key depends on it)
            notes.append(f"  from {urlparse(src).path} ({len(body)} bytes, {'stylesheet' if css else 'script'}): {'reference ' + refs[-1] if refs else 'no reference, own address + .map'}")
            if code == 200 and sm.get("version") == 3 and sm.get("sources") and embedded:
                keys.append(f"source_map_exposed:{urlparse(mp).path}")
    for p, key, judge in MORE:
        r = hit(p)
        if not r:
            continue
        label = ("dump" if dump_truth(p, r[1]) else None) if judge is None else judge(r[1])
        notes.append(f"{p}: {key.removesuffix('_exposed')} judge={label}")
        if label:
            keys.append(f"{key}:{p}")
    return {"file_keys": sorted(set(keys)), "notes": notes}


if __name__ == "__main__":
    print(json.dumps({o: truth(o.rstrip("/")) for o in sys.argv[1:]}, indent=1))
