package checks

import (
	"testing"

	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// Fixtures follow each pinned product's own source (see docs/checks/open_admin.md).
const (
	portainerStatus = `{"Version":"2.45.4","InstanceID":"5c2a8d0e-3a4f-4f6b-9a51-2f7b1c9d0e11"}`
	sparkMasterJSON = `{"url":"spark://spark-master:7077","workers":[],"aliveworkers":0,"cores":0,"coresused":0,` +
		`"memory":0,"memoryused":0,"resources":[],"resourcesused":[],"activeapps":[],"completedapps":[],` +
		`"activedrivers":[],"completeddrivers":[],"status":"ALIVE"}`
	airflowHealth = `{"metadatabase":{"status":"healthy"},"scheduler":{"status":"healthy",` +
		`"latest_scheduler_heartbeat":"2026-12-05T07:00:00+00:00"},"triggerer":{"status":null,` +
		`"latest_triggerer_heartbeat":null},"dag_processor":{"status":null,"latest_dag_processor_heartbeat":null}}`
)

func TestInfraConsoleJSONMatchers(t *testing.T) {
	cases := []struct {
		name  string
		match func(*probe.Response) (string, bool)
		pos   *probe.Response
		neg   map[string]*probe.Response
	}{
		{"portainer", portainerStatusMatch, resp(200, "application/json", portainerStatus), map[string]*probe.Response{
			"generic status JSON":           resp(200, "application/json", `{"status":"ok","version":"1.2.3"}`),
			"InstanceID not a UUID":         resp(200, "application/json", `{"Version":"2.45.4","InstanceID":"abc"}`),
			"Version not semver":            resp(200, "application/json", `{"Version":"latest","InstanceID":"5c2a8d0e-3a4f-4f6b-9a51-2f7b1c9d0e11"}`),
			"many other keys (another API)": resp(200, "application/json", `{"Version":"2.1.0","InstanceID":"5c2a8d0e-3a4f-4f6b-9a51-2f7b1c9d0e11","a":1,"b":2,"c":3}`),
			"HTML":                          resp(200, "text/html", portainerStatus),
			"401":                           resp(401, "application/json", portainerStatus),
		}},
		{"spark", sparkMasterJSONMatch, resp(200, "text/json;charset=utf-8", sparkMasterJSON), map[string]*probe.Response{
			"generic cluster JSON": resp(200, "application/json", `{"url":"http://x","workers":[],"status":"ok"}`),
			"not a spark:// url":   resp(200, "application/json", `{"url":"https://example.com","workers":[],"aliveworkers":0,"cores":0,"activeapps":[],"status":"ALIVE"}`),
			"missing counts":       resp(200, "application/json", `{"url":"spark://m:7077","status":"ALIVE"}`),
			"array":                resp(200, "application/json", `[]`),
		}},
		{"airflow", airflowHealthMatch, resp(200, "application/json", airflowHealth), map[string]*probe.Response{
			"common /health": resp(200, "application/json", `{"status":"ok"}`),
			"spring actuator health": resp(200, "application/vnd.spring-boot.actuator.v3+json",
				`{"status":"UP","components":{"db":{"status":"UP"}}}`),
			"metadatabase only":           resp(200, "application/json", `{"metadatabase":{"status":"healthy"}}`),
			"scheduler without heartbeat": resp(200, "application/json", `{"metadatabase":{"status":"healthy"},"scheduler":{"status":"healthy"}}`),
			"503 unhealthy page as HTML":  resp(200, "text/html", airflowHealth),
		}},
	}
	for _, c := range cases {
		if _, ok := c.match(c.pos); !ok {
			t.Errorf("%s: real product response not matched", c.name)
		}
		for n, r := range c.neg {
			if _, ok := c.match(r); ok {
				t.Errorf("%s: matched a look-alike: %s", c.name, n)
			}
		}
	}
}

func TestInfraConsoleHTMLProbes(t *testing.T) {
	byProduct := map[string][]pathProbe{}
	for _, p := range openAdminProbes {
		byProduct[p.product] = append(byProduct[p.product], p)
	}
	pages := map[string]string{
		"Portainer": `<!doctype html><html lang="en" ng-app="portainer" ng-strict-di data-edition="CE"><head>` +
			`<title>Portainer</title></head><body><div id="page-wrapper"><div class="loading">Loading Portainer...</div></div></body></html>`,
		"RabbitMQ management": `<!DOCTYPE html><html><head><title>RabbitMQ Management</title>` +
			`<script src="js/oidc-oauth/bootstrap.js" type="module"></script><script src="js/management-ejs.js"></script></head>` +
			`<body><div id="outer"></div></body></html>`,
		"Apache Spark master": `<!DOCTYPE html><html><head><title>Spark Master at spark://spark-master:7077</title>` +
			`</head><body><img src="/static/spark-logo.svg"/></body></html>`,
		"Apache Airflow": `<!DOCTYPE html><html><head><title>Sign In - Airflow</title>` +
			`<link href="/static/appbuilder/css/airflowDefaultTheme.css" rel="stylesheet"></head>` +
			`<body><div id="loginbox">Enter your login and password below</div></body></html>`,
		"mongo-express": `<!DOCTYPE html><html><head><title>Home - Mongo Express</title></head><body>` +
			`<a class="navbar-brand" href="">Mongo Express</a><script>window.ME_SETTINGS = {baseHref: '/'};</script></body></html>`,
	}
	for product, body := range pages {
		matched := false
		for _, p := range byProduct[product] {
			if _, ok := p.match(resp(200, "text/html", body)); ok {
				matched = true
			}
		}
		if !matched {
			t.Errorf("%s: its own page is not matched", product)
		}
		// no product's page matches another product's probes (look-alikes among consoles)
		for other, probes := range byProduct {
			if other == product || other == "" {
				continue
			}
			for _, p := range probes {
				if _, ok := p.match(resp(200, "text/html", body)); ok {
					t.Errorf("%s page matched %s probe %s", product, other, p.path)
				}
			}
		}
	}
	// pages that merely mention the products
	for _, body := range []string{
		`<html><title>How to secure RabbitMQ Management</title><p>open js/oidc-oauth/bootstrap.js</p></html>`,
		`<html><title>Blog: Portainer tips</title><p>Loading Portainer is fast</p></html>`,
		`<html><title>Spark Master at a glance - tutorial</title></html>`,
	} {
		for _, probes := range byProduct {
			for _, p := range probes {
				if p.key != "infra_console_exposed" && p.key != "db_admin_exposed" {
					continue
				}
				if _, ok := p.match(resp(200, "text/html", body)); ok && (p.product == "Portainer" || p.product == "RabbitMQ management" || p.product == "Apache Spark master") {
					t.Errorf("%s probe matched an article: %.60s", p.product, body)
				}
			}
		}
	}
}
