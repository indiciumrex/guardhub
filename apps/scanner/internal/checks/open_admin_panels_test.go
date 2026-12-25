package checks

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// Root pages as each pinned product's own template renders them (sources in
// docs/checks/open_admin.md); trimmed to the parts the markers come from.
var panelPages = map[string]string{
	"Grafana": `<!DOCTYPE html><html lang="en"><head><title>Grafana</title><link rel="mask-icon" href="public/img/grafana_mask_icon.svg">` +
		`</head><body class="theme-dark app-grafana"><div class="preloader" aria-label="Loading Grafana"></div><div id="reactRoot"></div>` +
		`<script nonce="">window.grafanaBootData = {user:{},settings:{}};</script></body></html>`,
	"Prometheus": `<!doctype html><html lang="en"><head><title>Prometheus Time Series Collection and Processing Server</title>` +
		`<script>const GLOBAL_CONSOLES_LINK='';const GLOBAL_AGENT_MODE='false';const GLOBAL_READY='true';const GLOBAL_LOOKBACKDELTA='5m';</script>` +
		`<script type="module" crossorigin src="./assets/index-abc.js"></script></head><body><div id="root"></div></body></html>`,
	"Prometheus Pushgateway": `<!DOCTYPE html><html lang="en"><head><title>Prometheus Pushgateway</title>` +
		`<script src="/static/functions.js?v=1"></script></head><body><a class="navbar-brand" href="#">Pushgateway</a>` +
		`<li id="metrics-li"><a href="#" onclick="pushgateway.switchToMetrics()">Metrics</a></li></body></html>`,
	"Jaeger UI": `<!doctype html><html lang="en"><head><title>Jaeger UI</title><script>function getJaegerUiConfig(){return {};}` +
		`function getJaegerVersion(){return {};}</script></head><body><div id="jaeger-ui-root"></div></body></html>`,
	"Traefik dashboard": `<!DOCTYPE html><html><head><title>Traefik Proxy</title><meta name="theme-color" content="#ddee6d" />` +
		`<script>window.APIUrl = "\/api\/";</script></head><body><div id="root"></div></body></html>`,
	"HashiCorp Consul": `<!DOCTYPE html><html lang="en"><head><title>Consul by HashiCorp</title>` +
		`<script type="application/json" data-consul-ui-config>{"ContentPath":"/ui/","ACLsEnabled":false}</script>` +
		`<script type="application/json" data-consul-ui-fs>{}</script></head><body></body></html>`,
	"HashiCorp Nomad": `<!DOCTYPE html><html><head><title>Nomad</title><meta name="nomad-ui/config/environment" content="%7B%7D" />` +
		`<link rel="stylesheet" href="/ui/assets/nomad-ui-0a1b2c.css"></head><body><script src="/ui/assets/nomad-ui-3d4e5f.js"></script></body></html>`,
	"Node-RED editor": `<!DOCTYPE html><html><head><title>Node-RED</title><link href="red/style.min.css?v=5.0.12" rel="stylesheet">` +
		`</head><body spellcheck="false"><div id="red-ui-editor"></div><script src="vendor/vendor.js?v=5.0.12"></script>` +
		`<script src="red/red.min.js?v=5.0.12"></script><script src="red/main.min.js?v=5.0.12"></script></body></html>`,
	"Apache Flink dashboard": `<!doctype html><html lang="en"><head><title>Apache Flink Web Dashboard</title><base href="/" />` +
		`<link rel="mask-icon" href="assets/favicon/safari-pinned-tab.svg" color="#aa1919" /></head><body><flink-root></flink-root></body></html>`,
	"Kafbat UI (Kafka)": `<!doctype html><html lang="en"><head><title>Kafbat UI</title><script>window.basePath = '';` +
		`window.__assetsPathBuilder = function (importer) { return window.basePath + "/" + importer; };</script></head>` +
		`<body><div id="root"></div><div id="portal-root"></div></body></html>`,
	"pgAdmin 4": `<!DOCTYPE html><html lang="en"><head><title>pgAdmin 4</title><script>window.resourceBasePath = "/static/js/generated/";</script>` +
		`<script src="/static/js/generated/pgadmin_commons.js"></script></head><body><div id="root" style="height: 100%"></div>` +
		`<div class="pg-sp-container"></div><script>window.renderSecurityPage('login_user', {});</script></body></html>`,
	"Apache Solr admin": `<!DOCTYPE html><html ng-app="solrAdminApp" ng-csp><head><title>Solr Admin</title>` +
		`<script src="js/angular/app.js?_=10.1.0"></script></head><body><div id="wrapper"><a href="#/" id="solr"><span>Apache SOLR</span></a></div></body></html>`,
	"Redis Commander": `<!doctype html><html lang="en"><head><meta name="redis-commander-url-prefix" content="" />` +
		`<title>Redis Commander</title><script type="module" src="./assets/index-x.js"></script></head><body><div id="root"></div></body></html>`,
	"Mailpit (mail catcher)": `<!DOCTYPE html><html lang="en"><head><title>Mailpit</title><link rel="stylesheet" href="/dist/app.css?v1.35.1">` +
		`</head><body><div class="container-fluid h-100 d-flex flex-column" id="app" data-webroot="/" data-version="v1.35.1"></div>` +
		`<script src="/dist/app.js?v1.35.1"></script></body></html>`,
}

// articles mention the products (and their titles) without being them.
var panelArticles = []string{
	`<html><head><title>Grafana vs Prometheus: which dashboard?</title></head><body><p>Grafana's reactRoot div and boot data...</p></body></html>`,
	`<html><head><title>Nomad</title></head><body><h1>Nomad</h1><p>Digital nomad travel blog.</p></body></html>`,
	`<html><head><title>Consul by HashiCorp - a review</title></head><body><p>The Consul UI config is stored as JSON.</p></body></html>`,
	`<html><head><title>Mailpit</title></head><body><p>Mailpit is a mail testing tool.</p></body></html>`,
	`<html><head><title>Traefik Proxy</title></head><body><p>Traefik Proxy docs mirror.</p></body></html>`,
	`<html><head><title>Solr Admin</title></head><body><p>How to open the Solr Admin UI.</p></body></html>`,
	`<html><head><title>pgAdmin 4</title></head><body><p>pgAdmin 4 download page.</p></body></html>`,
	`<html><head><title>Redis Commander</title></head><body><p>Install Redis Commander with npm.</p></body></html>`,
	`<html><head><title>Kafbat UI</title></head><body><p>Kafbat UI release notes.</p></body></html>`,
	`<html><head><title>Apache Flink Web Dashboard</title></head><body><p>Screenshot tour.</p></body></html>`,
	`<html><head><title>Prometheus Pushgateway</title></head><body><p>When to use the Pushgateway.</p></body></html>`,
	`<html><head><title>Jaeger UI</title></head><body><p>Tracing with Jaeger.</p></body></html>`,
	`<html><head><title>Node-RED</title></head><body><p>Node-RED flows for beginners.</p></body></html>`,
}

func panelProbesByProduct() map[string]pathProbe {
	out := map[string]pathProbe{}
	for _, p := range panelProbes {
		out[p.product] = p
	}
	return out
}

func TestOpenAdminPanelPagesMatchOnlyTheirOwnProduct(t *testing.T) {
	probes := panelProbesByProduct()
	for product, body := range panelPages {
		p, ok := probes[product]
		if !ok {
			t.Fatalf("no probe for %s", product)
		}
		if _, ok := p.match(resp(200, "text/html", body)); !ok {
			t.Errorf("%s: its own page is not matched", product)
		}
		for other, q := range probes {
			if other == product {
				continue
			}
			if _, ok := q.match(resp(200, "text/html", body)); ok {
				t.Errorf("%s page matched the %s probe", product, other)
			}
		}
		// any status but 200 is not the console answering
		for _, code := range []int{401, 403, 404, 500} {
			if _, ok := p.match(resp(code, "text/html", body)); ok {
				t.Errorf("%s: matched at status %d", product, code)
			}
		}
	}
	for _, a := range panelArticles {
		for product, p := range probes {
			if _, ok := p.match(resp(200, "text/html", a)); ok {
				t.Errorf("%s probe matched an article: %.60s", product, a)
			}
		}
	}
}

func TestOpenAdminJenkins(t *testing.T) {
	page := `<!DOCTYPE html><html><head data-rooturl="" data-resurl="/static/a1b2"><title>Dashboard - Jenkins</title>` +
		`<script src="/static/a1b2/scripts/hudson-behavior.js"></script></head>` +
		`<body id="jenkins" class="two-column jenkins-2.580.3" data-version="2.580.3"><h1>Welcome to Jenkins!</h1></body></html>`
	open := resp(200, "text/html;charset=utf-8", page)
	open.Header.Set("X-Jenkins", "2.580.3")
	if _, ok := jenkinsDashboardMatch(open); !ok {
		t.Fatal("open Jenkins dashboard not matched")
	}
	noHeader := resp(200, "text/html", page) // a copy of the page elsewhere: no X-Jenkins
	secured := resp(403, "text/html", page)
	secured.Header.Set("X-Jenkins", "2.580.3")
	login := resp(200, "text/html", page)
	login.Header.Set("X-Jenkins", "2.580.3")
	login.URL = mustURL(t, "https://ci.example.test/login?from=%2F")
	article := resp(200, "text/html", `<html><title>Jenkins tips</title><p>body id="jenkins"</p></html>`)
	article.Header.Set("X-Jenkins", "2.580.3")
	for name, r := range map[string]*probe.Response{"no X-Jenkins header": noHeader, "403 secured": secured, "login page": login, "no behaviour script": article} {
		if _, ok := jenkinsDashboardMatch(r); ok {
			t.Errorf("matched: %s", name)
		}
	}
}

func TestOpenAdminTomcatManager(t *testing.T) {
	r := resp(401, "text/html;charset=utf-8", `<html><head><title>401 Unauthorized</title></head><body><h1>401 Unauthorized</h1>`+
		`<p>You are not authorized to view this page.</p></body></html>`)
	r.Header.Set("WWW-Authenticate", `Basic realm="Tomcat Manager Application"`)
	if _, ok := tomcatManagerMatch(r); !ok {
		t.Fatal("Tomcat manager login not matched")
	}
	other := resp(401, "text/html", "x")
	other.Header.Set("WWW-Authenticate", `Basic realm="Restricted"`)
	blocked := resp(403, "text/html", `<html><head><title>403 Access Denied</title></head></html>`)
	blocked.Header.Set("WWW-Authenticate", `Basic realm="Tomcat Manager Application"`)
	page := resp(200, "text/html", `<p>realm="Tomcat Manager Application"</p>`)
	for name, r := range map[string]*probe.Response{"other realm": other, "403 (valve)": blocked, "200 article": page} {
		if _, ok := tomcatManagerMatch(r); ok {
			t.Errorf("matched: %s", name)
		}
	}
}

// The root-page consoles reuse the cached root GET: they add no request
// except Tomcat's /manager/html.
func TestOpenAdminPanelsReuseTheRootRequest(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	srv := site(t, false, map[string]http.HandlerFunc{
		"/": func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits[r.URL.Path]++
			mu.Unlock()
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(panelPages["Grafana"]))
		},
	})
	fs := run(t, OpenAdmin{}, srv.URL)
	requireKeys(t, fs, "monitoring_console_exposed")
	if f := findKey(t, fs, "monitoring_console_exposed"); f.Params["product"] != "Grafana" || f.Params["path"] != "/" {
		t.Fatalf("params %v", f.Params)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits["/"] != 1 {
		t.Fatalf("root fetched %d times", hits["/"])
	}
	for _, p := range panelProbes {
		if p.path != "/" && p.path != "/manager/html" {
			t.Errorf("%s probes %s: only the root (cached) and Tomcat's manager are allowed", p.product, p.path)
		}
		if strings.Contains(p.path, "?") {
			t.Errorf("%s: query in path", p.product)
		}
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
