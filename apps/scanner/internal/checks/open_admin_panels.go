package checks

// open_admin, second list: monitoring, infrastructure, database and developer
// consoles recognised on the site's own root page. Each product is usually
// deployed on its own host or port, so the root GET (already cached, the same
// request the other root signatures use) is the only request: the list costs
// no extra budget. The one exception is Tomcat's manager (/manager/html).
//
// Every marker pair is taken from the pinned product's own source at its tag
// (docs/checks/open_admin.md lists the source files) and measured against the
// real, digest-pinned product in the validation lab. Two independent markers
// are required, so a page that merely writes about the product cannot match;
// a status 200 (after same-host redirects) is required except for Tomcat's
// manager, whose login prompt (401 with its own realm) is what is reachable.
// Generic titles alone ("Nomad", "Alertmanager", "Netdata") never count.

import (
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// rootPanel: a product page at the site root. spaShell, because most of these
// consoles answer every path with the same shell (the soft-404 baseline would
// equal the real page); the two product markers carry the decision.
func rootPanel(key, product, group, desc string, preds ...func([]byte) bool) pathProbe {
	return pathProbe{path: "/", key: key, product: product, group: group, match: status200Where(desc, preds...), spaShell: true}
}

var panelProbes = []pathProbe{
	// Monitoring and observability consoles (metrics, dashboards, traces).
	rootPanel("monitoring_console_exposed", "Grafana", "grafana",
		`Grafana shell (window.grafanaBootData + id="reactRoot")`, bodyAll("window.grafanabootdata", `id="reactroot"`)),
	rootPanel("monitoring_console_exposed", "Prometheus", "prometheus",
		`Prometheus UI (GLOBAL_AGENT_MODE + GLOBAL_CONSOLES_LINK)`, bodyAll("global_agent_mode", "global_consoles_link")),
	rootPanel("monitoring_console_exposed", "Prometheus Pushgateway", "pushgateway",
		`Pushgateway page ("Prometheus Pushgateway" title + pushgateway.switchToMetrics())`,
		bodyAll("<title>prometheus pushgateway</title>", "pushgateway.switchtometrics()")),
	rootPanel("monitoring_console_exposed", "Jaeger UI", "jaeger",
		`Jaeger UI shell (id="jaeger-ui-root" + getJaegerVersion)`, bodyAll(`id="jaeger-ui-root"`, "getjaegerversion")),
	// Infrastructure control planes, CI servers and stream processors.
	rootPanel("infra_console_exposed", "Traefik dashboard", "traefik",
		`Traefik dashboard ("Traefik Proxy" title + window.APIUrl)`, bodyAll("<title>traefik proxy</title>", "window.apiurl")),
	rootPanel("infra_console_exposed", "HashiCorp Consul", "consul",
		`Consul UI ("Consul by HashiCorp" title + data-consul-ui-config)`, bodyAll("<title>consul by hashicorp</title>", "data-consul-ui-config")),
	rootPanel("infra_console_exposed", "HashiCorp Nomad", "nomad",
		`Nomad UI ("Nomad" title + /ui/assets/nomad-ui)`, bodyAll("<title>nomad</title>", "/ui/assets/nomad-ui")),
	{path: "/", key: "infra_console_exposed", product: "Jenkins", group: "jenkins", match: jenkinsDashboardMatch, spaShell: true},
	rootPanel("infra_console_exposed", "Node-RED editor", "node-red",
		`Node-RED editor (id="red-ui-editor" + red/main.min.js)`, bodyAll(`id="red-ui-editor"`, "red/main.min.js")),
	rootPanel("infra_console_exposed", "Apache Flink dashboard", "flink",
		`Flink web dashboard ("Apache Flink Web Dashboard" title + <flink-root>)`,
		bodyAll("<title>apache flink web dashboard</title>", "<flink-root>")),
	rootPanel("infra_console_exposed", "Kafbat UI (Kafka)", "kafka-ui",
		`Kafbat UI ("Kafbat UI" title + window.__assetsPathBuilder)`, bodyAll("<title>kafbat ui</title>", "window.__assetspathbuilder")),
	{path: "/manager/html", key: "infra_console_exposed", product: "Apache Tomcat Manager", group: "tomcat-manager", match: tomcatManagerMatch},
	// Database administration tools.
	rootPanel("db_admin_exposed", "pgAdmin 4", "pgadmin",
		`pgAdmin 4 page ("pgAdmin 4" title + window.renderSecurityPage or pgadmin_commons.js)`,
		bodyAll("<title>pgadmin 4</title>"), bodyAny("window.rendersecuritypage(", "pgadmin_commons.js")),
	rootPanel("db_admin_exposed", "Apache Solr admin", "solr",
		`Solr admin UI (ng-app="solrAdminApp" + "Solr Admin" title)`, bodyAll(`ng-app="solradminapp"`, "<title>solr admin</title>")),
	rootPanel("db_admin_exposed", "Redis Commander", "redis-commander",
		`Redis Commander ("Redis Commander" title + redis-commander-url-prefix meta)`,
		bodyAll("<title>redis commander</title>", `name="redis-commander-url-prefix"`)),
	// Adminer's official image serves it at the root; not a single-page shell, so the
	// soft-404 rule applies (same signature as the first list's /adminer.php).
	{path: "/", key: "db_admin_exposed", product: "Adminer", // same group as /adminer.php: one finding
		match: status200Where(`"Adminer" + "auth[driver]"|"adminer.org"`, bodyAll("adminer"), bodyAny("auth[driver]", "adminer.org"))},
	// Developer tools that must never face the internet.
	rootPanel("debug_endpoint_exposed", "Mailpit (mail catcher)", "mailpit",
		`Mailpit web UI ("Mailpit" title + data-webroot + dist/app.js)`, bodyAll("<title>mailpit</title>", "data-webroot=", "dist/app.js?v")),
}

// jenkinsDashboardMatch: Jenkins answering its dashboard without a login. The
// X-Jenkins header is sent on secured instances too, so the page must be the
// dashboard itself (body id="jenkins" + the Jenkins behaviour script), served
// 200 and not on /login. A secured Jenkins answers / with 403: never a match.
func jenkinsDashboardMatch(r *probe.Response) (string, bool) {
	if r.StatusCode != 200 || r.Header.Get("X-Jenkins") == "" || (r.URL != nil && strings.HasPrefix(r.URL.Path, "/login")) {
		return "", false
	}
	// (not the localised "Dashboard" title: the page language follows Accept-Language)
	if bodyAll(`id="jenkins"`, "hudson-behavior.js")(r.Body) {
		return `Jenkins dashboard (X-Jenkins header + body id="jenkins" + hudson-behavior.js, no login)`, true
	}
	return "", false
}

// tomcatManagerMatch: Tomcat's manager application asking for its own login
// (HTTP Basic, realm "Tomcat Manager Application"). No credentials are ever
// sent; the finding is that the manager is reachable from the internet.
func tomcatManagerMatch(r *probe.Response) (string, bool) {
	if r.StatusCode != 401 || !strings.Contains(r.Header.Get("WWW-Authenticate"), `realm="Tomcat Manager Application"`) {
		return "", false
	}
	return `Tomcat manager login (401, Basic realm "Tomcat Manager Application")`, true
}
