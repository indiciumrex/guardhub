# Check `open_admin` — open admin and debug panels

- **Code:** `apps/scanner/internal/checks/open_admin.go` (+ `signatures.go`) · tests: `open_admin_test.go`
- **Category:** exposure · **i18n:** `checks.json` → `open_admin`


**Merged checks (migration 0067).** `default_creds` (installers and setup wizards left open,
products that ship with a default login, by their login page or auth realm) and
`compute_console` (Jupyter with or without authentication) are part of this check: their probe
lists ([default_creds](default_creds.md), [compute_console](compute_console.md)) run first,
each on its own exactly as before, from a share of the scan budget held for them from the start
(`ReservedProbes`: the baseline and their 7 distinct paths), so this check's own long path list
can never crowd them out. Their finding keys (`installer_exposed`, `setup_wizard_exposed`,
`default_login_product`, `jupyter_open`, `jupyter_login_exposed`) keep their severities and
their fingerprints (`"fingerprint_as"`). One product can appear under two keys, as it did when
these were separate checks: Tomcat's manager is both an infrastructure console reachable from
the internet and a product with well-known default accounts. The admin oracle reads these
products its own way (form ids and field names with html.parser, the auth realm, Jupyter
Server's own `/api` and `/api/status`).
## What it detects and how

Every probe is a `GET` of a fixed path. A hit needs **status 200 (unless stated) and a product-specific content signature** (case-insensitive). The response must also not be byte-identical to the soft-404 baseline (`/guardhub-scanner-404-probe-7f3a9c1e`, shared and cached).

| Path | Finding key (severity) | `product` | Signature |
|---|---|---|---|
| `/console` | `debug_console_exposed` (critical) | Werkzeug debugger | `werkzeug` + (`__debugger__` or `interactive console`) |
| `/actuator` | `debug_endpoint_exposed` (high) | Spring Boot Actuator | `"_links"` + `/actuator` |
| `/actuator/env` | `debug_endpoint_exposed` (high) | Spring Boot Actuator | `"propertySources"` + `"activeProfiles"` |
| `/_profiler/` | `debug_endpoint_exposed` (high) | Symfony Profiler | (`symfony profiler` or `sf-toolbar`) + `profiler` |
| `/telescope` | `debug_endpoint_exposed` (high) | Laravel Telescope | `window.Telescope` |
| `/_debugbar/open` | `debug_endpoint_exposed` (high) | Laravel Debugbar | JSON with `"utime"` + `"datetime"` + `"uri"` |
| `/rails/info/properties` | `debug_endpoint_exposed` (high) | Rails info page | `Rails version` + `Ruby version` |
| `/phpmyadmin/`, `/phpMyAdmin/`, `/pma/` | `db_admin_exposed` (high) | phpMyAdmin | `phpmyadmin` + (`pma_username`, `pma_password`, `pmahomme`, `phpmyadmin.css` or `<title>phpmyadmin`) |
| `/adminer.php`, `/adminer/` | `db_admin_exposed` (high) | Adminer | `adminer` + (`auth[driver]` or `adminer.org`) |
| `/` | `db_admin_exposed` (high) | Elasticsearch | JSON + `"cluster_name"` + `You Know, for Search` (the REST-root tagline) |
| `/`, `/_utils/` | `db_admin_exposed` (high) | Apache CouchDB | JSON `{"couchdb":"Welcome"` + `"version"` (REST root), or `fauxton` (the Fauxton UI) |
| `/`, `/app/kibana` | `db_admin_exposed` (high) | Kibana | `kbn-injected-metadata` (single-page-app shell marker; `spaShell`) |
| `/server-status` | `server_status_exposed` (medium) | – | `Apache Server Status for` |
| `/server-info` | `server_status_exposed` (medium) | – | `Apache Server Information` (mod_info) |
| `/nginx_status` | `server_status_exposed` (medium) | – | `Active connections:` + `server accepts handled requests` |
| `/metrics` | `metrics_exposed` (medium) | – | HTTP 200, `text/plain` or OpenMetrics content type, `# HELP` + `# TYPE` lines (Prometheus exposition format); its own key so the fix text fits a metrics endpoint, not an Apache/nginx status page |
| `/wp-login.php` | `admin_login_exposed` (low) | – | password `<input>` + (`id="loginform"`, `wp-submit` or `user_login`) |
| `/admin`, `/admin/login`, `/administrator/` | `admin_login_exposed` (low) | – | password `<input>` and the final URL path or `<title>` mentions "admin" |

**Grouping:** probes of the same product (or group) stop after the first hit, and the remaining paths of that group are **not requested**. For example, once `/phpmyadmin/` matches, `/phpMyAdmin/` and `/pma/` are skipped, and only one admin-login finding is reported. `/actuator` and `/actuator/env` are separate findings because `/env` exposes configuration.

Django debug pages (`DEBUG = True`) are detected by `info_leak` (`debug_mode_enabled`) on its 404 probe, so they are not reported twice here.

Requests: at most 25 (23 paths + Tomcat's `/manager/html` + the shared baseline; the second list's root-page consoles reuse the cached `/` GET), or fewer when groups match (the Elasticsearch, CouchDB and Kibana root signatures reuse the single cached `/` GET).

## Evidence

Kind `http_response`; location is the probed URL. The payload has the status, content type, page `<title>` and **the name of the matched signature only**. Page bodies are never copied, because pages such as `/actuator/env` may contain secrets.

## Plain-language text (en)

For example, `debug_console_exposed`: "{product} debug console is publicly reachable". This kind of console lets a visitor run code on your server, which means a full takeover. Fix: turn off debug mode in production (Flask `debug=False`, `FLASK_DEBUG=0`), redeploy, and check your logs. `admin_login_exposed` is deliberately calm ("common and not a problem on its own"); it suggests 2FA, rate limiting or an IP allowlist.

## False-positive risk: low (medium for `admin_login_exposed`)

- Signatures are product markup, not words that appear in normal prose (tested: a "telescopes for sale" page, a status page saying "operational", and a prose mention of phpMyAdmin are all rejected).
- A 403/401 with the signature text does not count as exposure (tested: a secured Elasticsearch answering 401 at `/` is rejected).
- The Elasticsearch and CouchDB REST-root signatures require a JSON content-type, so a prose HTML page that quotes the markers (`"cluster_name"`, `You Know, for Search`, `"couchdb":"Welcome"`) is rejected (tested).
- SPA catch-alls are rejected by the baseline comparison; a catch-all that contains a login form everywhere is rejected too (tested). Kibana is the exception by design: its product marker `kbn-injected-metadata` identifies the app even though its shell answers every path (`spaShell`).
- `admin_login_exposed` can match a customer-facing login titled "Admin"; it is low severity for that reason.

## Why it is do-no-harm

Read-only GETs of fixed paths, rate-limited. **No form is ever submitted, no login is attempted and no console command is sent.** Debug consoles are identified from their landing page only.

## Infrastructure consoles and more data-store admin tools (2026-12)

New finding key `infra_console_exposed` (high): an infrastructure control plane answers from the
internet. As for phpMyAdmin, a reachable login page counts — the console itself is reachable.
Markers come from each pinned product's own source; JSON endpoints are parsed, not substring-matched.

| Product | Probe | Signature |
|---|---|---|
| Portainer CE | `/api/system/status`, `/api/status`, `/` | status JSON with exactly `Version` (semver) + `InstanceID` (UUID); or the UI shell `ng-app="portainer"` + "Loading Portainer" |
| RabbitMQ management | `/` | `<title>RabbitMQ Management</title>` + `js/oidc-oauth/bootstrap.js` or `js/management-ejs.js` |
| Apache Spark master | `/json/`, `/` | master state JSON (`url` = `spark://…`, `workers`, `aliveworkers`, `cores`, `activeapps`, `status`); or `<title>Spark Master at spark://` |
| Apache Airflow 2 | `/health`, `/login/` | health JSON (`metadatabase.status`, `scheduler.status`, `scheduler.latest_scheduler_heartbeat`); or "Sign In - Airflow" + Airflow theme asset |
| mongo-express (`db_admin_exposed`) | `/` | "- Mongo Express" title + `window.ME_SETTINGS` (a 401 from its basic auth never counts) |

Not added: MinIO console — no pullable official image to pin as a lab target (upstream repository
archived), so no measured signature. Lab targets: `rabbitmq`, `portainer` (no Docker socket mounted),
`mongo-express` (basic auth off), `spark`, `airflow` (heavy apps).

## Second list: consoles recognised on the root page (2026-12)

Most of these consoles run on their own host or port, so the check reads them from the **root page it
already fetched** (same-host redirects followed: Prometheus → `/query`, Consul and Nomad → `/ui/`,
Traefik → `/dashboard/`, Grafana and pgAdmin → `/login`, Solr → `/solr/`). The list costs **no extra
request**; the one exception is Tomcat's manager (`/manager/html`, one GET). Each needs **two
independent product markers** from the pinned product's own template, so an article about the product
does not match; titles alone ("Nomad", "Mailpit", "Solr Admin") never count (tested). Status 200 is
required (Tomcat: its login prompt). These pages are single-page shells answering every path, so the
soft-404 rule is not applied to them (`spaShell`, as for Kibana); the marker pair decides.

New finding key `monitoring_console_exposed` (medium): dashboards, metrics and traces describe the
infrastructure; several of these consoles need no login at all by default.

| Product (lab image, pinned) | Key | Markers (source at the tag) |
|---|---|---|
| Grafana 11.6.0 | `monitoring_console_exposed` | `window.grafanaBootData` + `id="reactRoot"` (`public/views/index.html`) |
| Prometheus 3.17.0 | `monitoring_console_exposed` | `GLOBAL_AGENT_MODE` + `GLOBAL_CONSOLES_LINK` (`web/ui/mantine-ui/index.html`; the title is configurable, not used) |
| Pushgateway 1.11.4 | `monitoring_console_exposed` | `<title>Prometheus Pushgateway</title>` + `pushgateway.switchToMetrics()` (`resources/template.html`) |
| Jaeger 2.23.0 | `monitoring_console_exposed` | `id="jaeger-ui-root"` + `getJaegerVersion` (jaeger-ui `packages/jaeger-ui/index.html`) |
| Traefik 3.8.3 (`--api.insecure`) | `infra_console_exposed` | `<title>Traefik Proxy</title>` + `window.APIUrl` (`webui/index.html`) |
| Consul 2.1.1 | `infra_console_exposed` | `<title>Consul by HashiCorp</title>` + `data-consul-ui-config` (`ui/packages/consul-ui/app/index.html`) |
| Nomad 2.1.1 | `infra_console_exposed` | `<title>Nomad</title>` + `/ui/assets/nomad-ui` (`ui/app/index.html`) |
| Jenkins 2.580.3 LTS | `infra_console_exposed` | `X-Jenkins` header + `body id="jenkins"` + `hudson-behavior.js`, 200 and not `/login`: the dashboard **without a login** (a secured Jenkins answers `/` with 403 and never matches) |
| Node-RED 5.0.12 | `infra_console_exposed` | `id="red-ui-editor"` + `red/main.min.js` (`editor-client/templates/index.mst`) |
| Apache Flink 2.3.1 | `infra_console_exposed` | `<title>Apache Flink Web Dashboard</title>` + `<flink-root>` (`flink-runtime-web/web-dashboard/src/index.html`) |
| Kafbat UI 1.5.1 | `infra_console_exposed` | `<title>Kafbat UI</title>` + `window.__assetsPathBuilder` (`frontend/index.html`) |
| Tomcat 11.0.30 manager | `infra_console_exposed` | `/manager/html`: 401 with `WWW-Authenticate: Basic realm="Tomcat Manager Application"` (`webapps/manager/WEB-INF/web.xml`). No credentials are ever sent |
| pgAdmin 4 9.20 | `db_admin_exposed` | `<title>pgAdmin 4</title>` + `window.renderSecurityPage(` or `pgadmin_commons.js` |
| Solr 10.1.0 | `db_admin_exposed` | `ng-app="solrAdminApp"` + `<title>Solr Admin</title>` (`solr/webapp/web/index.html`) |
| Redis Commander 1.0.2 | `db_admin_exposed` | `<title>Redis Commander</title>` + `<meta name="redis-commander-url-prefix">` |
| Adminer 5.4.1 (root) | `db_admin_exposed` | the first list's Adminer signature, at `/` (the official image's location); same group as `/adminer.php` |
| Mailpit 1.35.1 | `debug_endpoint_exposed` | `<title>Mailpit</title>` + `data-webroot=` + `dist/app.js?v` (`server/server.go`) |

Not added (0-FP): Alertmanager (only a generic title + `id="root"`), Netdata (its dashboard is downloaded
unversioned at build time: markers cannot be pinned), Selenium Grid (generic title + `id="root"`).
Vault and Keycloak are meant to be reachable by their clients, so a reachable UI is not a finding.

**Independent oracle** (`test_corpus/oracles/admin/oracle_admin.py`, CI header-truth): asks each product
through its own documented API (Grafana `/api/health`, Prometheus `/api/v1/status/buildinfo`, Consul
`/v1/agent/version`, Jenkins `/api/json`, Solr `/solr/admin/info/system`, Mailpit `/api/v1/info` …),
JSON parsed and type-checked; Tomcat by its realm on two manager URLs; metrics with the Prometheus
project's own parser (`prometheus_client`); pages with `html.parser` (forms, attributes), never
substrings. It also judges every first-list key, so the whole check is compared on every lab target.

Lab: the first list's Adminer, Apache `server-status`/`server-info` and nginx `stub_status` signatures
are now measured on the real products too (`oa-adminer`, `oa-httpd`, `oa-nginxstatus`).

## Budget sharing (bulk prober)

This check guesses a long path list, so it is a **bulk prober** (`checks.BulkProber`). A scan
runs it after every other check and lets it spend only the part of the per-scan request budget
that no other check still needs: 16 requests stay held for each other check until that check
finishes. When the budget runs out first, the check stops early and is reported **done** with
what it found so far, not failed, and the checks after it are not starved. The scan budget
itself does not change.
