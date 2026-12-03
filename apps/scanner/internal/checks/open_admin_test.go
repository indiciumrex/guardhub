package checks

import (
	"net/http"
	"sync"
	"testing"
)

func TestOpenAdminPositive(t *testing.T) {
	srv := site(t, false, map[string]http.HandlerFunc{
		"/console": html(`<html><head><title>Console // Werkzeug Debugger</title></head><body><h1>Interactive Console</h1><script>var CONSOLE_MODE = true;</script><a href="?__debugger__=yes&cmd=resource">x</a></body></html>`),
		"/actuator": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/vnd.spring-boot.actuator.v3+json")
			_, _ = w.Write([]byte(`{"_links":{"self":{"href":"http://x/actuator","templated":false},"health":{"href":"http://x/actuator/health"}}}`))
		},
		"/actuator/env":          text(`{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment","properties":{"DB_PASSWORD":{"value":"******"}}}]}`),
		"/_profiler/":            html(`<html><head><title>Symfony Profiler</title></head><body class="sf-toolbar">profiler search</body></html>`),
		"/telescope":             html(`<html><head><title>Telescope - Acme</title></head><body><div id="telescope"></div><script>window.Telescope = {"path":"telescope"};</script></body></html>`),
		"/_debugbar/open":        text(`[{"id":"X1","datetime":"2026-01-01 00:00:00","utime":"1767225600.1","method":"GET","uri":"/","ip":"1.2.3.4"}]`),
		"/rails/info/properties": html(`<table><tr><td>Rails version</td><td>7.1.0</td></tr><tr><td>Ruby version</td><td>3.3.0</td></tr></table>`),
		"/phpmyadmin/":           html(`<html><head><title>phpMyAdmin</title><link rel="stylesheet" href="themes/pmahomme/css/theme.css"></head><body><form><input type="text" name="pma_username"><input type="password" name="pma_password"></form></body></html>`),
		"/adminer.php":           html(`<html><head><title>Login - Adminer</title></head><body><form><select name="auth[driver]"></select><input type="password" name="auth[password]"></form><a href="https://www.adminer.org/">Adminer</a></body></html>`),
		"/server-status":         html(`<html><head><title>Apache Status</title></head><body><h1>Apache Server Status for example.com (via 10.0.0.1)</h1></body></html>`),
		"/wp-login.php":          html(`<html><head><title>Log In &lsaquo; Acme &#8212; WordPress</title></head><body><form name="loginform" id="loginform"><input type="text" name="log" id="user_login"><input type="password" name="pwd"><input type="submit" id="wp-submit"></form></body></html>`),
	})
	fs := run(t, OpenAdmin{}, srv.URL)
	requireKeys(t, fs,
		"debug_console_exposed",
		"debug_endpoint_exposed", "debug_endpoint_exposed", "debug_endpoint_exposed", "debug_endpoint_exposed", "debug_endpoint_exposed", "debug_endpoint_exposed",
		"db_admin_exposed", "db_admin_exposed",
		"server_status_exposed",
		"admin_login_exposed",
	)
	if f := findKey(t, fs, "debug_console_exposed"); f.Params["product"] != "Werkzeug debugger" || f.Params["path"] != "/console" {
		t.Fatalf("params %v", f.Params)
	}
	if f := findKey(t, fs, "admin_login_exposed"); f.Params["path"] != "/wp-login.php" {
		t.Fatalf("params %v", f.Params)
	}
}

func TestOpenAdminGenericAdminLoginAndGrouping(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	login := `<html><head><title>Admin login</title></head><body><form><input type="password" name="p"></form></body></html>`
	srv := site(t, false, map[string]http.HandlerFunc{
		"/admin": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/admin/login", http.StatusFound)
		},
		"/admin/login": func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits[r.URL.Path]++
			mu.Unlock()
			html(login)(w, r)
		},
		"/administrator/": func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits[r.URL.Path]++
			mu.Unlock()
			html(login)(w, r)
		},
	})
	fs := run(t, OpenAdmin{}, srv.URL)
	requireKeys(t, fs, "admin_login_exposed")
	if fs[0].Params["path"] != "/admin" {
		t.Fatalf("params %v", fs[0].Params)
	}
	if hits["/administrator/"] != 0 {
		t.Fatal("probes in a matched group must be skipped")
	}
}

func TestOpenAdminNegative(t *testing.T) {
	// SPA soft-404: every path is 200 with the same shell.
	requireKeys(t, run(t, OpenAdmin{}, site(t, true, nil).URL))

	// SPA soft-404 whose shell contains a login form everywhere.
	shellWithLogin := `<!doctype html><html><head><title>Admin - Acme</title></head><body><input type="password"></body></html>`
	requireKeys(t, run(t, OpenAdmin{}, newCatchAll(t, shellWithLogin)))

	// Pages that mention the products but lack the signatures.
	srv2 := site(t, false, map[string]http.HandlerFunc{
		"/server-status": html(`<title>Status</title><p>All systems operational</p>`),
		"/phpmyadmin/":   html(`<p>We do not use phpMyAdmin here.</p>`),
		"/actuator":      text(`{"status":"UP"}`),
		"/console":       html(`<title>Console</title><p>Game console shop</p>`),
		"/admin":         html(`<title>Admin</title><p>Restricted</p>`),
		"/telescope":     html(`<title>Telescopes for sale</title>`),
	})
	requireKeys(t, run(t, OpenAdmin{}, srv2.URL))

	// Real signature but behind 403: not exposed.
	srv3 := site(t, false, map[string]http.HandlerFunc{
		"/server-status": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Apache Server Status for x"))
		},
	})
	requireKeys(t, run(t, OpenAdmin{}, srv3.URL))
}

// Validation lab (WordPress mid-install): wp-login.php redirects to the
// installer, which has user_login + a password field. That is the installer
// (default_creds), not an exposed login page.
func TestOpenAdminWordPressInstallerIsNotALogin(t *testing.T) {
	installer := `<!doctype html><html><head><title>WordPress &rsaquo; Installation</title></head><body>
<form id="setup" method="post" action="install.php?step=2"><input name="weblog_title"><input name="user_name" id="user_login">
<input type="password" name="admin_password"></form></body></html>`
	srv := site(t, false, map[string]http.HandlerFunc{
		"/wp-login.php": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/wp-admin/install.php", http.StatusFound)
		},
		"/wp-admin/install.php": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(installer)) },
	})
	for _, f := range run(t, OpenAdmin{}, srv.URL) {
		if f.FindingKey == "admin_login_exposed" {
			t.Fatalf("installer reported as a login page: %+v", f)
		}
	}
}

// phpMyAdmin's official image serves it at the origin root (validation lab).
func TestOpenAdminPhpMyAdminAtRoot(t *testing.T) {
	srv := site(t, false, map[string]http.HandlerFunc{"/": func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>phpMyAdmin</title></head><body><form id="login_form" action="index.php?route=/"><input name="pma_username"><input type="password" name="pma_password"></form></body></html>`))
	}})
	f := findKey(t, run(t, OpenAdmin{}, srv.URL), "db_admin_exposed")
	if f.Params["product"] != "phpMyAdmin" || f.Params["path"] != "/" {
		t.Fatalf("%+v", f.Params)
	}
}

func TestOpenAdminServerInfo(t *testing.T) {
	// Apache mod_info page exposed: /server-status is not served, /server-info is.
	srv := site(t, false, map[string]http.HandlerFunc{
		"/server-info": html(`<html><head><title>Server Information</title></head><body><h1>Apache Server Information</h1><dl><dt>Server Settings</dt></dl></body></html>`),
	})
	f := findKey(t, run(t, OpenAdmin{}, srv.URL), "server_status_exposed")
	if f.Params["path"] != "/server-info" {
		t.Fatalf("%+v", f.Params)
	}

	// A page that merely mentions the words is not the mod_info page.
	doc := site(t, false, map[string]http.HandlerFunc{
		"/server-info": html(`<title>Info</title><p>Our Apache server is private; no information here.</p>`),
	})
	for _, f := range run(t, OpenAdmin{}, doc.URL) {
		if f.FindingKey == "server_status_exposed" {
			t.Fatalf("plain page reported as server-info: %+v", f)
		}
	}
}

func TestOpenAdminPrometheusMetrics(t *testing.T) {
	metrics := "# HELP http_requests_total Total requests.\n# TYPE http_requests_total counter\nhttp_requests_total{route=\"/api\"} 42\n"
	srv := site(t, false, map[string]http.HandlerFunc{"/metrics": func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(metrics))
	}})
	f := findKey(t, run(t, OpenAdmin{}, srv.URL), "server_status_exposed")
	if f.Params["path"] != "/metrics" {
		t.Fatalf("%+v", f.Params)
	}
	// an HTML page (e.g. docs) that quotes the format is not an exposed endpoint
	doc := site(t, false, map[string]http.HandlerFunc{"/metrics": func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><pre>" + metrics + "</pre></html>"))
	}})
	for _, f := range run(t, OpenAdmin{}, doc.URL) {
		if f.FindingKey == "server_status_exposed" {
			t.Fatalf("HTML docs page reported as metrics: %+v", f)
		}
	}
}

// jsonResp serves body as JSON with the given status (REST-root signatures
// require a JSON content-type, so a prose HTML page cannot match them).
func jsonResp(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func TestOpenAdminDataStores(t *testing.T) {
	// Elasticsearch REST root: cluster name + the engine's fixed tagline.
	es := site(t, false, map[string]http.HandlerFunc{
		"/": jsonResp(200, `{"name":"node-1","cluster_name":"docker-cluster","cluster_uuid":"aBcD","version":{"number":"8.11.0","lucene_version":"9.8.0"},"tagline":"You Know, for Search"}`),
	})
	if f := findKey(t, run(t, OpenAdmin{}, es.URL), "db_admin_exposed"); f.Params["product"] != "Elasticsearch" || f.Params["path"] != "/" {
		t.Fatalf("elasticsearch params %v", f.Params)
	}

	// CouchDB REST root ({"couchdb":"Welcome",...}).
	couch := site(t, false, map[string]http.HandlerFunc{
		"/": jsonResp(200, `{"couchdb":"Welcome","version":"3.3.2","uuid":"x","vendor":{"name":"The Apache Software Foundation"}}`),
	})
	if f := findKey(t, run(t, OpenAdmin{}, couch.URL), "db_admin_exposed"); f.Params["product"] != "Apache CouchDB" || f.Params["path"] != "/" {
		t.Fatalf("couchdb params %v", f.Params)
	}

	// CouchDB with only the Fauxton UI reachable (root is not the API here).
	fauxton := site(t, false, map[string]http.HandlerFunc{
		"/_utils/": html(`<!doctype html><html><head><title>Project Fauxton</title></head><body><div id="fauxton"></div></body></html>`),
	})
	if f := findKey(t, run(t, OpenAdmin{}, fauxton.URL), "db_admin_exposed"); f.Params["product"] != "Apache CouchDB" || f.Params["path"] != "/_utils/" {
		t.Fatalf("fauxton params %v", f.Params)
	}

	// Kibana: the single-page shell is served at every path (spaShell), so its
	// real UI equals the soft-404 baseline; the product marker still matches.
	kibana := `<!doctype html><html><head><title>Elastic</title></head><body><kbn-injected-metadata data="{}"></kbn-injected-metadata><div class="kbnWelcomeView"></div></body></html>`
	fs := run(t, OpenAdmin{}, newCatchAll(t, kibana))
	requireKeys(t, fs, "db_admin_exposed")
	if f := findKey(t, fs, "db_admin_exposed"); f.Params["product"] != "Kibana" {
		t.Fatalf("kibana params %v", f.Params)
	}
}

func TestOpenAdminDataStoresNegative(t *testing.T) {
	// Prose HTML that quotes the markers but is not the JSON REST API.
	prose := site(t, false, map[string]http.HandlerFunc{
		"/": html(`<title>Our stack</title><p>We run Elasticsearch ("You Know, for Search"); its cluster_name is private. CouchDB "Welcome" with a version too.</p>`),
	})
	requireKeys(t, run(t, OpenAdmin{}, prose.URL))

	// Secured Elasticsearch: the markers are present but the status is 401.
	es401 := site(t, false, map[string]http.HandlerFunc{
		"/": jsonResp(401, `{"error":{"reason":"missing authentication credentials"},"cluster_name":"c","tagline":"You Know, for Search"}`),
	})
	requireKeys(t, run(t, OpenAdmin{}, es401.URL))

	// A page that merely mentions Kibana, without the shell marker.
	requireKeys(t, run(t, OpenAdmin{}, newCatchAll(t, `<title>Kibana tips</title><p>How to install kibana on your server.</p>`)))
}
