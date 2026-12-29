"""Independent ground truth for open_admin (Gate L, CI header-truth). Lab origins only.

    python3 oracle_admin.py ORIGIN [ORIGIN ...] > admin.json

Not the scanner's method. A console counts when the product itself says so through its own
documented API (a JSON document with the product's own fields, parsed and type-checked) or, where
a product has no such API, through its page read with html.parser (forms, attributes, element
text), never by substring. Metrics are parsed with the Prometheus project's own parser
(prometheus_client). Only GETs; no form is submitted and no credentials are sent.

    monitoring_console_exposed  Grafana /api/health, Prometheus /api/v1/status/buildinfo,
                                Pushgateway /api/v1/status, Jaeger /api/v3/services
    infra_console_exposed       Traefik /api/version, Consul /v1/agent/version, Nomad /v1/agent/self,
                                Jenkins /api/json (hudson.model.Hudson, no login), Node-RED /settings,
                                Flink /config, Kafbat UI /api/info, Tomcat manager (/manager/status
                                realm), Portainer, RabbitMQ (/api/overview realm), Spark, Airflow
    db_admin_exposed            pgAdmin (/misc/ping + its login page), Solr /solr/admin/info/system,
                                Redis Commander /api/v3/openapi.json, phpMyAdmin / Adminer / mongo-express
                                pages (forms), Elasticsearch /_cluster/health, CouchDB /_up + root, Kibana
    debug_endpoint_exposed      Mailpit /api/v1/info; Spring Boot actuator JSON; Laravel Debugbar JSON;
                                Telescope / Symfony profiler / Rails info pages (html.parser)
    debug_console_exposed       the Werkzeug console page (html.parser)
    server_status_exposed       Apache /server-status?auto (machine-readable), mod_info page, nginx stub_status
    metrics_exposed             /metrics parsed by prometheus_client (text/plain or OpenMetrics)
    admin_login_exposed         a <form> with a password <input> on the same admin paths, not an installer
  merged from default_creds and compute_console (check-ids.json "retired_into": open_admin):
    installer_exposed           WordPress / Drupal / Joomla installer forms, Nextcloud's first-run
                                admin form (html.parser: form ids, field names, the page title)
    setup_wizard_exposed        Jenkins' "Unlock Jenkins" page (its security-token password field)
    default_login_product       Grafana (/api/health + its /login page), RabbitMQ (title + API realm),
                                Tomcat manager (/manager/html realm)
    jupyter_open                Jupyter Server /api/status answered without a login (authenticated
                                by default)
    jupyter_login_exposed       Jupyter Server /api (its version, public by design) + /api/status
                                refused + a password form at /login

Output (merged by oracles/headers/compare.py): {origin: {"admin_keys": [...], "notes": [...]}}.
"""

from __future__ import annotations

import json
import re
import ssl
import sys
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from urllib.parse import urlparse

from prometheus_client.parser import text_string_to_metric_families

TLS = ssl._create_unverified_context()  # noqa: S323 (content, not certificates, is judged)
TLS.minimum_version = ssl.TLSVersion.TLSv1
TLS.set_ciphers("DEFAULT@SECLEVEL=0")


class SameHost(urllib.request.HTTPRedirectHandler):
    """Follow redirects on the same host only (as a visitor's browser would show that site)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201
        if urlparse(newurl).hostname != urlparse(req.full_url).hostname:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(SameHost, urllib.request.HTTPSHandler(context=TLS))


class R:
    def __init__(self, status: int, headers, body: str, url: str) -> None:  # noqa: ANN001
        self.status, self.headers, self.body, self.url = status, headers, body, url

    @property
    def ctype(self) -> str:
        return (self.headers.get("Content-Type") or "").lower()

    def json(self):  # noqa: ANN201
        if self.status != 200 or "json" not in self.ctype:
            return None
        try:
            return json.loads(self.body)
        except ValueError:
            return None


CACHE: dict[str, R] = {}


def get(url: str) -> R:
    if url in CACHE:
        return CACHE[url]
    try:
        r = OPENER.open(urllib.request.Request(url, headers={"User-Agent": "guardhub-lab-oracle"}), timeout=20)  # noqa: S310
    except urllib.error.HTTPError as e:
        r = e
    out = R(r.status, r.headers, r.read(1 << 20).decode("utf-8", "replace"), r.geturl())
    CACHE[url] = out
    return out


class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.title = ""
        self._in_title = False
        self.tags: list[tuple[str, dict[str, str]]] = []
        self.text: list[str] = []
        self.scripts: list[str] = []
        self._in_script = False

    def handle_starttag(self, tag, attrs):  # noqa: ANN001, ANN201
        a = {k.lower(): (v or "") for k, v in attrs}
        self.tags.append((tag, a))
        self._in_title = tag == "title"
        self._in_script = tag == "script"

    def handle_endtag(self, tag):  # noqa: ANN001, ANN201
        if tag == "title":
            self._in_title = False
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):  # noqa: ANN001, ANN201
        if self._in_title:
            self.title += data
        elif self._in_script:
            self.scripts.append(data)
        else:
            self.text.append(data)

    def has(self, tag: str, **want: str) -> bool:
        return any(t == tag and all(a.get(k.replace("_", "-")) == v for k, v in want.items()) for t, a in self.tags)

    def attr_values(self, tag: str, attr: str) -> list[str]:
        return [a.get(attr, "") for t, a in self.tags if t == tag and attr in a]


def page(url: str, soft404: bool = True) -> tuple[R, Page]:
    """The page at url, parsed. With soft404, a page identical to the origin's answer for a
    path that cannot exist (a catch-all: the same page everywhere) is treated as absent."""
    r = get(url)
    p = Page()
    if soft404:
        u = urlparse(url)
        miss = get(f"{u.scheme}://{u.netloc}/guardhub-oracle-missing-4b1d9e")
        if miss.status == r.status and miss.body == r.body:
            return r, p
    if r.status == 200 and "html" in r.ctype:
        p.feed(r.body)
    return r, p


def is_str(*vals) -> bool:  # noqa: ANN002
    return all(isinstance(v, str) and v for v in vals)


SEMVER = re.compile(r"^v?\d+\.\d+\.\d+")

# ---- product judges: (key, product name, judge(origin) -> note or "") ----


def grafana(o: str) -> str:
    d = get(o + "/api/health").json()
    return f"Grafana {d.get('version')}" if isinstance(d, dict) and d.get("database") == "ok" and is_str(d.get("version")) else ""


def prometheus(o: str) -> str:
    d = get(o + "/api/v1/status/buildinfo").json()
    data = d.get("data") if isinstance(d, dict) else None
    ok = isinstance(data, dict) and d.get("status") == "success" and is_str(data.get("version"), data.get("goVersion"))
    return f"Prometheus {data['version']}" if ok else ""


def pushgateway(o: str) -> str:
    d = get(o + "/api/v1/status").json()
    b = (d.get("data") or {}).get("build_information") if isinstance(d, dict) and isinstance(d.get("data"), dict) else None
    return f"Pushgateway {b['version']}" if isinstance(b, dict) and is_str(b.get("version"), b.get("goVersion")) else ""


def jaeger(o: str) -> str:
    d = get(o + "/api/v3/services").json()
    s = d.get("services") if isinstance(d, dict) else None
    return "Jaeger services API" if isinstance(s, list) and any(isinstance(x, str) and "jaeger" in x for x in s) else ""


def traefik(o: str) -> str:
    d = get(o + "/api/version").json()
    return f"Traefik {d['Version']}" if isinstance(d, dict) and is_str(d.get("Version"), d.get("Codename")) else ""


def consul(o: str) -> str:
    d = get(o + "/v1/agent/version").json()
    return f"Consul {d['HumanVersion']}" if isinstance(d, dict) and is_str(d.get("HumanVersion"), d.get("SHA")) else ""


def nomad(o: str) -> str:
    d = get(o + "/v1/agent/self").json()
    v = ((d.get("config") or {}).get("Version") or {}) if isinstance(d, dict) else {}
    return f"Nomad {v.get('Version')}" if isinstance(v, dict) and is_str(v.get("Version")) and isinstance(d.get("member"), dict) else ""


def jenkins(o: str) -> str:
    d = get(o + "/api/json").json()
    ok = isinstance(d, dict) and d.get("_class") == "hudson.model.Hudson" and isinstance(d.get("jobs"), list)
    return "Jenkins controller API readable without a login" if ok else ""


def nodered(o: str) -> str:
    d = get(o + "/settings").json()
    return f"Node-RED {d['version']}" if isinstance(d, dict) and is_str(d.get("httpNodeRoot"), d.get("version")) else ""


def flink(o: str) -> str:
    d = get(o + "/config").json()
    ok = isinstance(d, dict) and is_str(d.get("flink-version")) and isinstance(d.get("features"), dict) and "web-submit" in d["features"]
    return f"Flink {d['flink-version']}" if ok else ""


def kafbat(o: str) -> str:
    d = get(o + "/api/info").json()
    b = d.get("build") if isinstance(d, dict) else None
    return f"Kafbat UI {b.get('version')}" if isinstance(b, dict) and is_str(b.get("version")) and "enabledFeatures" in d else ""


def realm(o: str, path: str, name: str) -> bool:
    r = get(o + path)
    m = re.search(r'realm="([^"]*)"', r.headers.get("WWW-Authenticate") or "")
    return r.status == 401 and bool(m) and m.group(1) == name


def tomcat_manager(o: str) -> str:
    # its status page sits behind the same realm: two of the manager's own URLs ask for it
    ok = realm(o, "/manager/html", "Tomcat Manager Application") and realm(o, "/manager/status", "Tomcat Manager Application")
    return "Tomcat manager realm on /manager/html and /manager/status" if ok else ""


def portainer(o: str) -> str:
    for path in ("/api/system/status", "/api/status"):
        d = get(o + path).json()
        if isinstance(d, dict) and is_str(d.get("Version"), d.get("InstanceID")):
            try:
                uuid.UUID(d["InstanceID"])
            except ValueError:
                continue
            if SEMVER.match(d["Version"]):
                return f"Portainer {d['Version']} ({path})"
    _, p = page(o + "/", soft404=False)
    if any(a.get("ng-app") == "portainer" for t, a in p.tags if t == "html"):
        return "Portainer UI shell (html ng-app=portainer)"
    return ""


def rabbitmq(o: str) -> str:
    _, p = page(o + "/", soft404=False)
    ui = p.title.strip() == "RabbitMQ Management"
    return "RabbitMQ management UI (title) and its API's realm" if ui and realm(o, "/api/overview", "RabbitMQ Management") else ""


def spark(o: str) -> str:
    d = get(o + "/json/").json()
    if isinstance(d, dict) and str(d.get("url", "")).startswith("spark://") and isinstance(d.get("workers"), list) and is_str(d.get("status")):
        return "Spark master state document"
    _, p = page(o + "/", soft404=False)
    return "Spark master page (title)" if p.title.strip().startswith("Spark Master at spark://") else ""


def airflow(o: str) -> str:
    d = get(o + "/health").json()
    if isinstance(d, dict) and isinstance(d.get("metadatabase"), dict) and isinstance(d.get("scheduler"), dict) and "latest_scheduler_heartbeat" in d["scheduler"]:
        return "Airflow /health document"
    return ""


def pgadmin(o: str) -> str:
    ping = get(o + "/misc/ping")
    _, p = page(o + "/", soft404=False)
    return "pgAdmin: /misc/ping answers PING and / is its login page" if ping.status == 200 and ping.body.strip() == "PING" and p.title.strip() == "pgAdmin 4" else ""


def solr(o: str) -> str:
    r = get(o + "/solr/admin/info/system?wt=json")
    d = r.json()
    lucene = d.get("lucene") if isinstance(d, dict) else None
    return f"Solr {lucene['solr-spec-version']}" if isinstance(lucene, dict) and is_str(lucene.get("solr-spec-version")) else ""


def redis_commander(o: str) -> str:
    d = get(o + "/api/v3/openapi.json").json()
    return "Redis Commander API (openapi info.title)" if isinstance(d, dict) and (d.get("info") or {}).get("title") == "Redis Commander API" else ""


def phpmyadmin(o: str) -> str:
    for path in ("/", "/phpmyadmin/", "/phpMyAdmin/", "/pma/"):
        _, p = page(o + path, soft404=path != "/")
        names = set(p.attr_values("input", "name"))
        if {"pma_username", "pma_password"} <= names:
            return f"phpMyAdmin login form at {path}"
    return ""


def adminer(o: str) -> str:
    for path in ("/adminer.php", "/adminer/", "/"):
        _, p = page(o + path, soft404=path != "/")
        if "auth[driver]" in p.attr_values("select", "name") + p.attr_values("input", "name") and "adminer" in p.title.lower():
            return f"Adminer login form at {path}"
    return ""


def mongo_express(o: str) -> str:
    _, p = page(o + "/", soft404=False)
    ok = p.title.strip().endswith("- Mongo Express") and any("ME_SETTINGS" in s for s in p.scripts)
    return "mongo-express home page" if ok else ""


def elasticsearch(o: str) -> str:
    d = get(o + "/_cluster/health").json()
    return "Elasticsearch cluster health readable" if isinstance(d, dict) and is_str(d.get("cluster_name"), d.get("status")) and "number_of_nodes" in d else ""


def couchdb(o: str) -> str:
    up = get(o + "/_up").json()
    root = get(o + "/").json()
    ok = isinstance(up, dict) and up.get("status") == "ok" and isinstance(root, dict) and root.get("couchdb") == "Welcome"
    return "CouchDB /_up and root" if ok else ""


def kibana(o: str) -> str:
    d = get(o + "/api/status").json()
    v = d.get("version") if isinstance(d, dict) else None
    return "Kibana status API" if isinstance(v, dict) and is_str(v.get("number")) and "status" in d else ""


def mailpit(o: str) -> str:
    d = get(o + "/api/v1/info").json()
    return f"Mailpit {d['Version']}" if isinstance(d, dict) and is_str(d.get("Version")) and "Messages" in d and "Database" in d else ""


def actuator(o: str) -> list[str]:
    out = []
    d = get(o + "/actuator").json()
    links = d.get("_links") if isinstance(d, dict) else None
    if isinstance(links, dict) and isinstance(links.get("self"), dict) and str(links["self"].get("href", "")).rstrip("/").endswith("/actuator"):
        out.append("actuator links")
    e = get(o + "/actuator/env").json()
    if isinstance(e, dict) and isinstance(e.get("propertySources"), list) and isinstance(e.get("activeProfiles"), list):
        out.append("actuator env")
    return out


def debugbar(o: str) -> str:
    r = get(o + "/_debugbar/open")
    try:
        d = json.loads(r.body) if r.status == 200 else None
    except ValueError:
        d = None
    ok = isinstance(d, list) and d and isinstance(d[0], dict) and {"utime", "datetime", "uri"} <= set(d[0])
    return "Laravel Debugbar open handler" if ok else ""


def telescope(o: str) -> str:
    _, p = page(o + "/telescope")
    return "Laravel Telescope page" if any(re.search(r"window\.Telescope\s*=", s) for s in p.scripts) else ""


def profiler(o: str) -> str:
    _, p = page(o + "/_profiler/")
    return "Symfony profiler page" if "symfony profiler" in p.title.lower() else ""


def rails_info(o: str) -> str:
    _, p = page(o + "/rails/info/properties")
    cells = [t.strip() for t in p.text]
    return "Rails info properties" if "Rails version" in cells and "Ruby version" in cells else ""


def werkzeug(o: str) -> str:
    _, p = page(o + "/console")
    src = " ".join(p.attr_values("script", "src") + p.attr_values("link", "href") + p.attr_values("a", "href"))
    return "Werkzeug console" if "werkzeug" in (p.title + " ".join(p.scripts)).lower() and "__debugger__" in (src + " ".join(p.scripts)) else ""


def server_status(o: str) -> list[str]:
    out = []
    r = get(o + "/server-status?auto")
    if r.status == 200 and "text/plain" in r.ctype and re.search(r"^Total Accesses: \d+$", r.body, re.M) and re.search(r"^Scoreboard: ", r.body, re.M):
        out.append("Apache mod_status (?auto)")
    _, p = page(o + "/server-info")
    if any(t.strip().startswith("Apache Server Information") for t in p.text):
        out.append("Apache mod_info page")
    r = get(o + "/nginx_status")
    if r.status == 200 and re.fullmatch(
        r"Active connections: \d+ \nserver accepts handled requests\n \d+ \d+ \d+ \nReading: \d+ Writing: \d+ Waiting: \d+ \n", r.body
    ):
        out.append("nginx stub_status")
    return out


def metrics(o: str) -> str:
    r = get(o + "/metrics")
    if r.status != 200 or not (r.ctype.startswith("text/plain") or "openmetrics" in r.ctype):
        return ""
    try:
        fams = list(text_string_to_metric_families(r.body))
    except Exception:  # noqa: BLE001 (not the exposition format)
        return ""
    # a real exposition documents its families (# HELP / # TYPE), not only bare samples
    typed = [f for f in fams if f.documentation or f.type != "unknown"]
    return f"{len(typed)} metric families (prometheus_client)" if typed else ""


INSTALLER = re.compile(r"\b(install|installation|installer|setup)\b", re.I)


def admin_login(o: str) -> str:
    for path in ("/wp-login.php", "/admin", "/admin/login", "/administrator/"):
        r, p = page(o + path)
        if r.status != 200 or not any(t == "input" and a.get("type", "").lower() == "password" for t, a in p.tags):
            continue
        if path == "/wp-login.php":
            if p.has("form", id="loginform"):
                return "WordPress login form"
            continue
        if INSTALLER.search(p.title):
            continue
        if "admin" in urlparse(r.url).path.lower() or "admin" in p.title.lower():
            return f"password form on {path}"
    return ""


def _title(p: Page) -> str:
    return " ".join(p.title.split()).lower()


def wp_installer(o: str) -> str:
    r, p = page(o + "/wp-admin/install.php")
    ok = r.status == 200 and "wordpress" in _title(p) and "install" in _title(p) and (p.has("form", id="setup") or p.has("select", id="language"))
    return "WordPress installer form" if ok else ""


def drupal_installer(o: str) -> str:
    r, p = page(o + "/core/install.php")
    forms = [a.get("id", "") for t, a in p.tags if t == "form"]
    ok = r.status == 200 and "drupal" in _title(p) and any(f.startswith("install-") for f in forms)
    return "Drupal installer form" if ok else ""


def joomla_installer(o: str) -> str:
    r, p = page(o + "/installation/")
    ok = r.status == 200 and "joomla" in _title(p) and any(n.startswith("jform[") for n in p.attr_values("input", "name"))
    return "Joomla web installer form" if ok else ""


def nextcloud_installer(o: str) -> str:
    r, p = page(o + "/", soft404=False)
    ok = r.status == 200 and "nextcloud" in _title(p) and "adminlogin" in p.attr_values("input", "name") + p.attr_values("input", "id")
    return "Nextcloud first-run admin form" if ok else ""


def jenkins_unlock(o: str) -> str:
    for path in ("/", "/login"):
        r, p = page(o + path, soft404=False)
        if r.status in (200, 403) and "jenkins" in _title(p) and p.has("input", id="security-token") and "unlock jenkins" in " ".join(p.text).lower():
            return f"Unlock Jenkins page at {path}"
    return ""


def grafana_login(o: str) -> str:
    if not grafana(o):
        return ""
    r, _ = page(o + "/login", soft404=False)
    return "Grafana /api/health and its login page" if r.status == 200 and "html" in r.ctype else ""


def tomcat_login(o: str) -> str:
    return "Tomcat manager realm on /manager/html" if realm(o, "/manager/html", "Tomcat Manager Application") else ""


def jupyter_open(o: str) -> str:
    d = get(o + "/api/status").json()
    ok = isinstance(d, dict) and isinstance(d.get("kernels"), int) and is_str(d.get("started"))
    return "Jupyter Server /api/status answered without a login" if ok else ""


def jupyter_login(o: str) -> str:
    d = get(o + "/api").json()
    if not (isinstance(d, dict) and is_str(d.get("version"))) or get(o + "/api/status").status not in (401, 403):
        return ""
    r, p = page(o + "/login", soft404=False)
    pw = any(t == "input" and a.get("type", "").lower() == "password" for t, a in p.tags)
    return f"Jupyter Server {d['version']}: /api/status refused, password form at /login" if r.status == 200 and pw else ""


JUDGES = [
    ("monitoring_console_exposed", grafana),
    ("monitoring_console_exposed", prometheus),
    ("monitoring_console_exposed", pushgateway),
    ("monitoring_console_exposed", jaeger),
    ("infra_console_exposed", traefik),
    ("infra_console_exposed", consul),
    ("infra_console_exposed", nomad),
    ("infra_console_exposed", jenkins),
    ("infra_console_exposed", nodered),
    ("infra_console_exposed", flink),
    ("infra_console_exposed", kafbat),
    ("infra_console_exposed", tomcat_manager),
    ("infra_console_exposed", portainer),
    ("infra_console_exposed", rabbitmq),
    ("infra_console_exposed", spark),
    ("infra_console_exposed", airflow),
    ("db_admin_exposed", pgadmin),
    ("db_admin_exposed", solr),
    ("db_admin_exposed", redis_commander),
    ("db_admin_exposed", phpmyadmin),
    ("db_admin_exposed", adminer),
    ("db_admin_exposed", mongo_express),
    ("db_admin_exposed", elasticsearch),
    ("db_admin_exposed", couchdb),
    ("db_admin_exposed", kibana),
    ("debug_endpoint_exposed", mailpit),
    ("debug_endpoint_exposed", debugbar),
    ("debug_endpoint_exposed", telescope),
    ("debug_endpoint_exposed", profiler),
    ("debug_endpoint_exposed", rails_info),
    ("debug_console_exposed", werkzeug),
    ("metrics_exposed", metrics),
    ("admin_login_exposed", admin_login),
    # merged from default_creds and compute_console
    ("installer_exposed", wp_installer),
    ("installer_exposed", drupal_installer),
    ("installer_exposed", joomla_installer),
    ("installer_exposed", nextcloud_installer),
    ("setup_wizard_exposed", jenkins_unlock),
    ("default_login_product", grafana_login),
    ("default_login_product", rabbitmq),
    ("default_login_product", tomcat_login),
    ("jupyter_open", jupyter_open),
    ("jupyter_login_exposed", jupyter_login),
]


def judge(origin: str) -> dict:
    keys: set[str] = set()
    notes: list[str] = []
    try:
        for key, fn in JUDGES:
            if note := fn(origin):
                keys.add(key)
                notes.append(f"admin: {key}: {note}")
        for note in actuator(origin):
            keys.add("debug_endpoint_exposed")
            notes.append(f"admin: debug_endpoint_exposed: {note}")
        for note in server_status(origin):
            keys.add("server_status_exposed")
            notes.append(f"admin: server_status_exposed: {note}")
    except Exception as e:  # noqa: BLE001 (reported, and it fails the comparison)
        return {"admin_keys": [], "notes": [f"fetch failed (admin oracle): {urlparse(origin).hostname}: {type(e).__name__}: {e}"]}
    return {"admin_keys": sorted(keys), "notes": notes}


if __name__ == "__main__":
    origins = sys.argv[1:]
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(judge, origins))
    json.dump(dict(zip(origins, results, strict=True)), sys.stdout, indent=1)
