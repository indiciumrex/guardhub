package checks

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"testing"
)

func bin(ct string, body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", ct)
		_, _ = w.Write(body)
	}
}

const mysqlDump = "-- MySQL dump 10.13\n--\nCREATE TABLE `users` (\n  `id` int NOT NULL\n);\nINSERT INTO `users` VALUES (1),(2);\n"

func gz(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func TestExposedFilesPositives(t *testing.T) {
	srv := site(t, false, map[string]http.HandlerFunc{
		"/":                  html(`<!doctype html><title>Shop</title><script src="/app.js"></script><script src="https://cdn.example/x.js"></script>`),
		"/app.js":            text("console.log(1)\n//# sourceMappingURL=app.js.map\n"),
		"/app.js.map":        bin("application/json", []byte(`{"version":3,"sources":["src/app.ts"],"sourcesContent":["export const a = 1"],"mappings":"AAAA"}`)),
		"/backup.sql":        text(mysqlDump),
		"/db.sql.gz":         bin("application/gzip", gz("-- PostgreSQL database dump\nCREATE TABLE public.orders (id int);\nCOPY public.orders (id) FROM stdin;\n1\n\\.\n")),
		"/wp-config.php.bak": bin("application/octet-stream", []byte("<?php\ndefine( 'DB_NAME', 'wp' );\ndefine( 'DB_PASSWORD', 'hunter2' );\n")),
		"/backup.tar.gz":     bin("application/gzip", gz("not really a tar")),
		"/.DS_Store":         bin("application/octet-stream", append([]byte("\x00\x00\x00\x01Bud1"), make([]byte, 64)...)),
	})
	fs := run(t, ExposedFiles{}, srv.URL)
	requireKeys(t, fs, "database_dump_exposed", "database_dump_exposed", "source_backup_exposed", "archive_backup_exposed", "ds_store_exposed", "source_map_exposed")
	for _, f := range fs {
		if bytes.Contains([]byte(f.Evidence.RedactedPayload), []byte("hunter2")) {
			t.Fatalf("a value leaked into the evidence: %s", f.Evidence.RedactedPayload)
		}
	}
	if p := findKey(t, fs, "source_map_exposed").Params; p["path"] != "/app.js.map" || p["source_count"] != "1" {
		t.Fatalf("source map params %v", p)
	}
}

func TestExposedFilesNegatives(t *testing.T) {
	srv := site(t, false, map[string]http.HandlerFunc{
		"/":              html(`<!doctype html><title>Shop</title><script src="/app.js"></script>`),
		"/app.js":        text("console.log(1)\n//# sourceMappingURL=app.js.map\n"),
		"/app.js.map":    bin("application/json", []byte(`{"version":3,"sources":["src/app.ts"],"mappings":"AAAA"}`)), // names only
		"/dump.sql":      text("-- MySQL dump 10.13\nCREATE TABLE `users` (`id` int);\n"),                             // schema only
		"/index.php.bak": html("<!doctype html><html><body>Rendered page</body></html>"),                              // executed, not source
		"/backup.zip":    html("<!doctype html><p>Download our brochure</p>"),                                         // not an archive
		"/.DS_Store":     text("nothing here"),
	})
	requireKeys(t, run(t, ExposedFiles{}, srv.URL))
}

const gitlabCI = "stages:\n  - build\n  - test\nbuild-job:\n  stage: build\n  script:\n    - make build\n"

const jenkinsfile = "pipeline {\n  agent any\n  stages {\n    stage('Build') {\n      steps { sh 'make' }\n    }\n  }\n}\n"

const swaggerUI = `<!doctype html><html><head><title>Swagger UI</title><link rel="stylesheet" href="./swagger-ui.css"></head><body><div id="swagger-ui"></div><script src="./swagger-ui-bundle.js"></script><script>window.ui = SwaggerUIBundle({url:"/openapi.json"})</script></body></html>`

const hgRequires = "revlogv1\ndotencode\nfncache\ngeneraldelta\nstore\n"

const phpinfoOut = `<!doctype html><html><head><title>phpinfo()</title></head><body><h1>PHP Version 8.3.2</h1><table><tr><td>Zend Engine</td><td>v4.3.2</td></tr></table></body></html>`

func TestExposedFilesNewClassesPositives(t *testing.T) {
	srv := site(t, false, map[string]http.HandlerFunc{
		"/.svn/wc.db":      bin("application/octet-stream", append([]byte("SQLite format 3\x00"), make([]byte, 64)...)),
		"/.hg/requires":    text(hgRequires),
		"/swagger.json":    bin("application/json", []byte(`{"openapi":"3.0.1","info":{"title":"Shop API","version":"1"},"paths":{}}`)),
		"/swagger-ui.html": html(swaggerUI),
		"/.gitlab-ci.yml":  text(gitlabCI),
		"/Jenkinsfile":     text(jenkinsfile),
		"/phpinfo.php":     html(phpinfoOut),
	})
	fs := run(t, ExposedFiles{}, srv.URL)
	requireKeys(t, fs,
		"api_docs_exposed", "api_docs_exposed",
		"ci_config_exposed", "ci_config_exposed",
		"phpinfo_exposed",
		"vcs_metadata_exposed", "vcs_metadata_exposed")
	svn := false
	hg := false
	for _, f := range fs {
		if f.FindingKey == "vcs_metadata_exposed" {
			switch f.Params["system"] {
			case "Subversion":
				svn = true
			case "Mercurial":
				hg = true
			}
		}
	}
	if !svn || !hg {
		t.Fatalf("expected Subversion and Mercurial vcs findings, got %+v", fs)
	}
}

func TestExposedFilesNewClassesNegatives(t *testing.T) {
	// Every lookalike returns a distinct 200 (not the soft-404 baseline), so
	// only content-confirmation keeps these out.
	srv := site(t, false, map[string]http.HandlerFunc{
		"/.svn/wc.db":      html("<!doctype html><title>Not found</title><p>svn</p>"),           // HTML, not SQLite
		"/.hg/requires":    html("<!doctype html><title>App</title><p>requires login</p>"),      // HTML, not hg tokens
		"/swagger.json":    html("<!doctype html><title>App</title><div id=root></div>"),        // SPA shell, not a spec
		"/openapi.json":    bin("application/json", []byte(`{"name":"not a spec","items":[]}`)), // JSON, no openapi key
		"/swagger-ui.html": html("<!doctype html><title>Our API</title><p>Contact us</p>"),      // no UI bundle marker
		"/.gitlab-ci.yml":  html("<!doctype html><title>404</title><p>stages of grief</p>"),     // HTML, no CI keys
		"/Jenkinsfile":     text("Our office is near the Jenkins pipeline company.\n"),          // prose, not a pipeline
		"/phpinfo.php":     html("<!doctype html><title>Shop</title><p>We love PHP here.</p>"),  // mentions PHP only
		"/info.php":        html("<!doctype html><title>Info</title><p>Company info.</p>"),
	})
	requireKeys(t, run(t, ExposedFiles{}, srv.URL))
}

func TestExposedFilesSoftNotFound(t *testing.T) {
	// a catch-all answering every path with the same body: nothing may be reported
	srv := site(t, true, map[string]http.HandlerFunc{})
	requireKeys(t, run(t, ExposedFiles{}, srv.URL))
}

func TestExposedFilesDefaultPage(t *testing.T) {
	srv := site(t, false, map[string]http.HandlerFunc{
		"/": html("<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n</head><body><h1>Welcome to nginx!</h1></body></html>"),
	})
	fs := run(t, ExposedFiles{}, srv.URL)
	requireKeys(t, fs, "default_page_exposed")
	if s := findKey(t, fs, "default_page_exposed").Params["server"]; s != "nginx" {
		t.Fatalf("server %q", s)
	}
}

func TestExposedFilesCrossOriginMapIgnored(t *testing.T) {
	srv := site(t, false, map[string]http.HandlerFunc{
		"/":       html(`<!doctype html><title>x</title><script src="/a.js"></script>`),
		"/a.js":   text("x()\n//# sourceMappingURL=https://cdn.example/a.js.map\n"),
		"/a.js.m": text(""),
	})
	requireKeys(t, run(t, ExposedFiles{}, srv.URL))
}
