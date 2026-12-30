package checks

// open_admin: finds debug consoles, framework debug endpoints, database
// admin tools, server status pages and admin login pages that are reachable
// from the internet. Each hit needs a product-specific content signature;
// a 200 status alone never counts. Only GETs; no form is ever submitted.

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// OpenAdmin implements the open_admin check.
type OpenAdmin struct{}

// ID implements Check.
func (OpenAdmin) ID() string { return evidence.CheckOpenAdmin }

// BulkProbe implements BulkProber (dozens of admin-console paths).
func (OpenAdmin) BulkProbe() {}

// mergedAdminProbes: the probe lists of the checks merged into open_admin (default_creds,
// compute_console; check-ids.json "retired_into"), run exactly as before, each list on its own
// (its own baseline and product groups), first and from a reserved share of the budget.
var mergedAdminProbes = [][]pathProbe{defaultCredsProbes, computeConsoleProbes}

// mergedAdminRequests is the most requests the merged lists send: the baseline and their
// distinct paths (the probe client caches a GET, so a path named twice costs one request).
func mergedAdminRequests() int {
	paths := map[string]bool{baselinePath: true}
	for _, list := range mergedAdminProbes {
		for _, p := range list {
			paths[p.path] = true
		}
	}
	return len(paths)
}

// ReservedProbes implements Reserver: the merged checks' requests are held for open_admin from
// the start of the scan, as their own non-bulk shares were before the merge.
func (OpenAdmin) ReservedProbes() int { return mergedAdminRequests() }

var passwordInputRe = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']?password`)

// openAdminProbes is the fixed, ordered probe list (see docs/checks/open_admin.md).
var openAdminProbes = []pathProbe{
	{path: "/console", key: "debug_console_exposed", product: "Werkzeug debugger",
		match: status200Where(`"Werkzeug" + "__debugger__"|"Interactive Console"`,
			bodyAll("werkzeug"), bodyAny("__debugger__", "interactive console"))},
	{path: "/actuator", key: "debug_endpoint_exposed", product: "Spring Boot Actuator",
		match: status200All(`"_links"`, `/actuator`)},
	{path: "/actuator/env", key: "debug_endpoint_exposed", product: "Spring Boot Actuator", group: "actuator-env",
		match: status200All(`"propertySources"`, `"activeProfiles"`)},
	{path: "/_profiler/", key: "debug_endpoint_exposed", product: "Symfony Profiler",
		match: status200Where(`"Symfony Profiler"|"sf-toolbar"`, bodyAny("symfony profiler", "sf-toolbar"), bodyAll("profiler"))},
	{path: "/telescope", key: "debug_endpoint_exposed", product: "Laravel Telescope",
		match: status200All("window.Telescope")},
	{path: "/_debugbar/open", key: "debug_endpoint_exposed", product: "Laravel Debugbar",
		match: status200All(`"utime"`, `"datetime"`, `"uri"`)},
	{path: "/rails/info/properties", key: "debug_endpoint_exposed", product: "Rails info page",
		match: status200All("Rails version", "Ruby version")},
	// "/" first: the official docker image serves phpMyAdmin at the origin root
	// (its own site, e.g. pma.example.com). The root GET is cached.
	{path: "/", key: "db_admin_exposed", product: "phpMyAdmin", match: phpMyAdminMatch},
	{path: "/phpmyadmin/", key: "db_admin_exposed", product: "phpMyAdmin", match: phpMyAdminMatch},
	{path: "/phpMyAdmin/", key: "db_admin_exposed", product: "phpMyAdmin", match: phpMyAdminMatch},
	{path: "/pma/", key: "db_admin_exposed", product: "phpMyAdmin", match: phpMyAdminMatch},
	{path: "/adminer.php", key: "db_admin_exposed", product: "Adminer",
		match: status200Where(`"Adminer" + "auth[driver]"|"adminer.org"`, bodyAll("adminer"), bodyAny("auth[driver]", "adminer.org"))},
	{path: "/adminer/", key: "db_admin_exposed", product: "Adminer",
		match: status200Where(`"Adminer" + "auth[driver]"|"adminer.org"`, bodyAll("adminer"), bodyAny("auth[driver]", "adminer.org"))},
	// Data stores whose HTTP API or web admin UI is reachable from the
	// internet. A product-specific marker is required; as with phpMyAdmin, a
	// reachable login or landing page still counts (the tool is reachable).
	{path: "/", key: "db_admin_exposed", product: "Elasticsearch", group: "elasticsearch", match: elasticsearchMatch},
	{path: "/", key: "db_admin_exposed", product: "Apache CouchDB", group: "couchdb", match: couchdbMatch},
	{path: "/_utils/", key: "db_admin_exposed", product: "Apache CouchDB", group: "couchdb",
		match: status200Where(`CouchDB Fauxton ("fauxton")`, bodyAll("fauxton"))},
	// Kibana serves its single-page shell at every path, so its real UI equals
	// the soft-404 baseline: match on the product marker with spaShell set.
	{path: "/", key: "db_admin_exposed", product: "Kibana", group: "kibana",
		match: status200Where(`Kibana shell ("kbn-injected-metadata")`, bodyAll("kbn-injected-metadata")), spaShell: true},
	{path: "/app/kibana", key: "db_admin_exposed", product: "Kibana", group: "kibana",
		match: status200Where(`Kibana shell ("kbn-injected-metadata")`, bodyAll("kbn-injected-metadata")), spaShell: true},
	// Infrastructure control planes (message broker, container manager, cluster
	// scheduler, workflow orchestrator) and one more data-store admin tool. Each
	// has a product-specific marker read from the pinned product's own source; a
	// structured JSON endpoint is parsed, not substring-matched. A reachable login
	// page counts, as for phpMyAdmin: the console itself is reachable.
	{path: "/api/system/status", key: "infra_console_exposed", product: "Portainer", group: "portainer", match: portainerStatusMatch},
	{path: "/api/status", key: "infra_console_exposed", product: "Portainer", group: "portainer", match: portainerStatusMatch},
	{path: "/", key: "infra_console_exposed", product: "Portainer", group: "portainer",
		match: status200Where(`Portainer shell (ng-app="portainer" + "Loading Portainer")`, bodyAll(`ng-app="portainer"`, "loading portainer"))},
	{path: "/", key: "infra_console_exposed", product: "RabbitMQ management", group: "rabbitmq",
		match: status200Where(`"RabbitMQ Management" title + management UI scripts`,
			bodyAll("<title>rabbitmq management</title>"), bodyAny("js/oidc-oauth/bootstrap.js", "js/management-ejs.js"))},
	{path: "/json/", key: "infra_console_exposed", product: "Apache Spark master", group: "spark", match: sparkMasterJSONMatch},
	{path: "/", key: "infra_console_exposed", product: "Apache Spark master", group: "spark",
		match: status200Where(`"Spark Master at spark://" title`, bodyAll("<title>spark master at spark://"))},
	{path: "/health", key: "infra_console_exposed", product: "Apache Airflow", group: "airflow", match: airflowHealthMatch},
	{path: "/login/", key: "infra_console_exposed", product: "Apache Airflow", group: "airflow",
		match: status200Where(`Airflow sign-in page ("Sign In - Airflow" + Airflow theme)`,
			bodyAll("sign in - airflow"), bodyAny("airflowdefaulttheme.css", "pin_32.png"))},
	{path: "/", key: "db_admin_exposed", product: "mongo-express", group: "mongo-express",
		match: status200Where(`"Mongo Express" page + window.ME_SETTINGS`, bodyAll("- mongo express</title>", "window.me_settings"))},
	{path: "/server-status", key: "server_status_exposed", group: "server-status",
		match: status200All("Apache Server Status for")},
	{path: "/server-info", key: "server_status_exposed", group: "server-status",
		match: status200All("Apache Server Information")},
	{path: "/nginx_status", key: "server_status_exposed", group: "server-status",
		match: status200All("Active connections:", "server accepts handled requests")},
	// Prometheus metrics (internal counters, routes, versions) open to anyone.
	{path: "/metrics", key: "metrics_exposed", group: "prometheus-metrics", match: prometheusMatch},
	{path: "/wp-login.php", key: "admin_login_exposed", group: "admin-login",
		match: func(r *probe.Response) (string, bool) {
			// id="loginform" only: the installer page also has user_login + a password
			// field (validation lab: a mid-install site was reported as "login exposed").
			if r.StatusCode == 200 && passwordInputRe.Match(r.Body) && bodyAll(`id="loginform"`)(r.Body) {
				return `WordPress login form ("loginform" + password field)`, true
			}
			return "", false
		}},
	{path: "/admin", key: "admin_login_exposed", group: "admin-login", match: adminLoginMatch},
	{path: "/admin/login", key: "admin_login_exposed", group: "admin-login", match: adminLoginMatch},
	{path: "/administrator/", key: "admin_login_exposed", group: "admin-login", match: adminLoginMatch},
}

func phpMyAdminMatch(r *probe.Response) (string, bool) {
	return status200Where(`"phpMyAdmin" + login form markers`,
		bodyAll("phpmyadmin"), bodyAny("pma_username", "pma_password", "pmahomme", "phpmyadmin.css", "<title>phpmyadmin"))(r)
}

// isJSON reports whether the response is served as JSON (so a prose HTML page
// that merely quotes a product's JSON cannot match a REST-root signature).
func isJSON(r *probe.Response) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "json")
}

// elasticsearchMatch: the Elasticsearch REST root, whose JSON carries the
// cluster name and the engine's fixed tagline. An open root means the whole
// cluster's data is readable and writable over HTTP (a 401 does not match).
func elasticsearchMatch(r *probe.Response) (string, bool) {
	if r.StatusCode == 200 && isJSON(r) && bodyAll(`"cluster_name"`, "you know, for search")(r.Body) {
		return `Elasticsearch root ("cluster_name" + "You Know, for Search")`, true
	}
	return "", false
}

// couchdbMatch: the CouchDB REST root ({"couchdb":"Welcome",...}). An open
// root means the database server answers anyone over HTTP.
func couchdbMatch(r *probe.Response) (string, bool) {
	if r.StatusCode == 200 && isJSON(r) && bodyAll(`"couchdb"`, "welcome", `"version"`)(r.Body) {
		return `CouchDB root ("couchdb":"Welcome" + version)`, true
	}
	return "", false
}

// installerTitleRe: page titles of install/setup wizards.
var installerTitleRe = regexp.MustCompile(`(?i)\b(install|installation|installer|setup)\b`)

// adminLoginMatch: an HTML page with a password field that is about an
// admin area (final URL or page text mentions "admin").
func adminLoginMatch(r *probe.Response) (string, bool) {
	if r.StatusCode != 200 || !passwordInputRe.Match(r.Body) {
		return "", false
	}
	// An install/setup wizard has a password field too (choose the admin
	// password) but is not a login: default_creds reports installers.
	// (Validation lab: WordPress mid-install, /admin -> /wp-admin/install.php.)
	if installerTitleRe.MatchString(pageTitle(r.Body)) {
		return "", false
	}
	if strings.Contains(strings.ToLower(r.URL.Path), "admin") || containsFold([]byte(pageTitle(r.Body)), "admin") {
		return `password field on an admin page`, true
	}
	return "", false
}

// allAdminProbes: the first list, then the root-page consoles (open_admin_panels.go).
var allAdminProbes = append(append([]pathProbe{}, openAdminProbes...), panelProbes...)

// Run implements Check.
func (c OpenAdmin) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	reserved := probe.WithoutYield(ctx) // the merged checks' share does not yield
	var out []evidence.Finding
	for _, list := range mergedAdminProbes {
		fs, err := runProbes(reserved, c.ID(), t, list)
		out = append(out, fs...)
		if err != nil {
			return out, err // includes "unreachable": nothing answered, the bulk list is not sent
		}
	}
	fs, err := runProbes(ctx, c.ID(), t, allAdminProbes)
	return append(out, fs...), err
}

// prometheusMatch: the Prometheus/OpenMetrics text exposition format, served
// as plain text (an HTML page that merely mentions "# HELP" does not count).
func prometheusMatch(r *probe.Response) (string, bool) {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if r.StatusCode != 200 || (!strings.HasPrefix(ct, "text/plain") && !strings.Contains(ct, "openmetrics")) {
		return "", false
	}
	if bodyAll("# HELP ", "# TYPE ")(r.Body) {
		return `Prometheus metrics ("# HELP" + "# TYPE" lines, text/plain)`, true
	}
	return "", false
}

// portainerStatusMatch: Portainer's public status document, {"Version": ...,
// "InstanceID": <uuid>} (api/portainer.go Status; served even after the
// 5-minute admin-initialisation lock).
func portainerStatusMatch(r *probe.Response) (string, bool) {
	if r.StatusCode != 200 || !isJSON(r) {
		return "", false
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(r.Body, &doc) != nil || len(doc) > 4 {
		return "", false
	}
	var version, instance string
	if json.Unmarshal(doc["Version"], &version) != nil || json.Unmarshal(doc["InstanceID"], &instance) != nil {
		return "", false
	}
	if !semverRe.MatchString(version) || !uuidRe.MatchString(instance) {
		return "", false
	}
	return `Portainer status ("Version" + "InstanceID" UUID)`, true
}

// sparkMasterJSONMatch: the standalone master's state document (JsonProtocol.
// writeMasterState): a spark:// URL, worker and application counts, a status.
func sparkMasterJSONMatch(r *probe.Response) (string, bool) {
	if r.StatusCode != 200 || !isJSON(r) {
		return "", false
	}
	var doc struct {
		URL          string           `json:"url"`
		Workers      *json.RawMessage `json:"workers"`
		AliveWorkers *int             `json:"aliveworkers"`
		Cores        *int             `json:"cores"`
		ActiveApps   *json.RawMessage `json:"activeapps"`
		Status       string           `json:"status"`
	}
	if json.Unmarshal(r.Body, &doc) != nil || !strings.HasPrefix(doc.URL, "spark://") ||
		doc.Workers == nil || doc.AliveWorkers == nil || doc.Cores == nil || doc.ActiveApps == nil || doc.Status == "" {
		return "", false
	}
	return `Spark master state ("url": spark://... + workers, cores, activeapps, status)`, true
}

// airflowHealthMatch: Airflow 2's /health document (api/common/airflow_health.py):
// "metadatabase" and "scheduler" objects with a "status", the scheduler with its
// heartbeat field.
func airflowHealthMatch(r *probe.Response) (string, bool) {
	if r.StatusCode != 200 || !isJSON(r) {
		return "", false
	}
	var doc struct {
		Metadatabase *struct {
			Status *string `json:"status"`
		} `json:"metadatabase"`
		Scheduler *struct {
			Status    *string          `json:"status"`
			Heartbeat *json.RawMessage `json:"latest_scheduler_heartbeat"`
		} `json:"scheduler"`
	}
	if json.Unmarshal(r.Body, &doc) != nil || doc.Metadatabase == nil || doc.Metadatabase.Status == nil ||
		doc.Scheduler == nil || doc.Scheduler.Status == nil || doc.Scheduler.Heartbeat == nil {
		return "", false
	}
	return `Airflow health ("metadatabase" + "scheduler" with "latest_scheduler_heartbeat")`, true
}

var (
	semverRe = regexp.MustCompile(`^\d+\.\d+\.\d+`)
	uuidRe   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)
