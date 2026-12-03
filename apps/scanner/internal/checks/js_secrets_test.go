package checks

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/hksolutions/guardhub/apps/scanner/internal/labfixture"
)

func TestJSSecretsFound(t *testing.T) {
	gh := labfixture.MustSecret("github_pat", "jsk1")
	live := labfixture.MustSecret("stripe_live_secret", "jsk2")
	test := labfixture.MustSecret("stripe_test_secret", "jsk3")
	srv := site(t, false, map[string]http.HandlerFunc{
		"/":                html(`<!doctype html><title>Shop</title><script>Stripe("` + live + `")</script><script src="/static/app.js"></script><script src="/static/pay.js"></script>`),
		"/static/app.js":   js(`const cfg={token:"` + gh + `"};fetch("/api",{headers:{Authorization:"token "+cfg.token}})`),
		"/static/pay.js":   js(`var k="` + test + `";`),
		"/static/other.js": js(`never referenced: ` + gh),
	})
	fs := run(t, JSSecrets{}, srv.URL)
	requireKeys(t, fs, "secret_in_javascript", "secret_in_javascript", "test_secret_in_javascript")
	for _, f := range fs {
		for _, v := range []string{gh, live, test} {
			if strings.Contains(f.Evidence.RedactedPayload, v) || strings.Contains(f.Evidence.Location, v) {
				t.Fatalf("an unmasked secret in the evidence: %+v", f.Evidence)
			}
		}
	}
	if p := findKey(t, fs, "test_secret_in_javascript").Params; p["secret_type"] != "Stripe test-mode secret key" || !strings.HasSuffix(p["script"], "/static/pay.js") {
		t.Fatalf("test key params %v", p)
	}
}

func TestJSSecretsNegatives(t *testing.T) {
	srv := site(t, false, map[string]http.HandlerFunc{
		"/": html(`<!doctype html><title>Shop</title>
<script src="/static/app.js"></script><script src="https://cdn.example.test/x.js"></script>
<script>var stripe = Stripe("pk_live_51HxQ2bKzP7vTn4mYc8RdLs3wE9jUa6fGh1"); var password = "Password";</script>`),
		// placeholders and publishable keys only; the error page of a missing script is HTML
		"/static/app.js": js(`const t="ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";const label={password:"Enter your password"};`),
	})
	requireKeys(t, run(t, JSSecrets{}, srv.URL))
}

// smap builds a version-3 source map whose sourcesContent holds the given
// original-source strings (one per source file).
func smap(t *testing.T, srcs ...string) string {
	t.Helper()
	sources := make([]string, len(srcs))
	for i := range srcs {
		sources[i] = "../src/f" + string(rune('0'+i)) + ".ts"
	}
	m := map[string]any{"version": 3, "file": "app.min.js", "sources": sources, "sourcesContent": srcs, "names": []string{}, "mappings": "AAAA"}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// jsMap serves a minified script that points at ref with a //# sourceMappingURL
// comment (ref="" omits it).
func jsMap(body, ref string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		out := body
		if ref != "" {
			out += "\n//# sourceMappingURL=" + ref + "\n"
		}
		_, _ = w.Write([]byte(out))
	}
}

func mapJSON(m string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(m))
	}
}

func TestJSSecretsSourceMapComment(t *testing.T) {
	gh := labfixture.MustSecret("github_pat", "sm1")
	srv := site(t, false, map[string]http.HandlerFunc{
		"/":                      html(`<!doctype html><title>Shop</title><script src="/static/app.min.js"></script>`),
		"/static/app.min.js":     jsMap(`function a(){return 1}a();`, "app.min.js.map"),
		"/static/app.min.js.map": mapJSON(smap(t, `export const token = "`+gh+`";`, `export const ready = true;`)),
	})
	fs := run(t, JSSecrets{}, srv.URL)
	requireKeys(t, fs, "secret_in_javascript")
	f := findKey(t, fs, "secret_in_javascript")
	if !strings.HasSuffix(f.Evidence.Location, "/static/app.min.js.map#github_pat") {
		t.Fatalf("location %q", f.Evidence.Location)
	}
	if strings.Contains(f.Evidence.RedactedPayload, gh) || strings.Contains(f.Evidence.Location, gh) {
		t.Fatalf("unmasked secret in evidence: %+v", f.Evidence)
	}
	if !strings.Contains(f.Evidence.RedactedPayload, "source map") {
		t.Fatalf("evidence should name the source map: %q", f.Evidence.RedactedPayload)
	}
}

func TestJSSecretsSourceMapHeaders(t *testing.T) {
	test := labfixture.MustSecret("stripe_test_secret", "sm2")
	m := smap(t, `var k = "`+test+`";`)
	for _, hdr := range []string{"SourceMap", "X-SourceMap"} {
		srv := site(t, false, map[string]http.HandlerFunc{
			"/": html(`<!doctype html><title>Shop</title><script src="/static/pay.min.js"></script>`),
			"/static/pay.min.js": func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/javascript")
				w.Header().Set(hdr, "pay.min.js.map")
				_, _ = w.Write([]byte(`function p(){}p();`))
			},
			"/static/pay.min.js.map": mapJSON(m),
		})
		fs := run(t, JSSecrets{}, srv.URL)
		requireKeys(t, fs, "test_secret_in_javascript")
		if !strings.HasSuffix(findKey(t, fs, "test_secret_in_javascript").Evidence.Location, "/static/pay.min.js.map#stripe_test_secret") {
			t.Fatalf("%s: wrong location", hdr)
		}
	}
}

func TestJSSecretsSourceMapNegatives(t *testing.T) {
	gh := labfixture.MustSecret("github_pat", "sm3")
	// a map with no sourcesContent, a data: ref, a cross-origin ref, a non-v3 map,
	// and a clean map: none reveals a credential to js_secrets.
	v4 := strings.Replace(smap(t, `const token = "`+gh+`";`), `"version":3`, `"version":4`, 1)
	dataRef := "data:application/json;base64,eyJ2ZXJzaW9uIjozfQ=="
	cases := map[string]map[string]http.HandlerFunc{
		"no-sources-content": {
			"/":             html(`<!doctype html><title>t</title><script src="/a.min.js"></script>`),
			"/a.min.js":     jsMap(`function a(){}`, "a.min.js.map"),
			"/a.min.js.map": mapJSON(`{"version":3,"file":"a.min.js","sources":["../src/a.ts"],"names":[],"mappings":"AAAA"}`),
		},
		"data-ref": {
			"/":         html(`<!doctype html><title>t</title><script src="/b.min.js"></script>`),
			"/b.min.js": jsMap(`function b(){}`, dataRef),
		},
		"cross-origin-ref": {
			"/":         html(`<!doctype html><title>t</title><script src="/c.min.js"></script>`),
			"/c.min.js": jsMap(`function c(){}`, "https://cdn.example.test/c.min.js.map"),
		},
		"non-v3": {
			"/":             html(`<!doctype html><title>t</title><script src="/d.min.js"></script>`),
			"/d.min.js":     jsMap(`function d(){}`, "d.min.js.map"),
			"/d.min.js.map": mapJSON(v4),
		},
		"clean-map": {
			"/":             html(`<!doctype html><title>t</title><script src="/e.min.js"></script>`),
			"/e.min.js":     jsMap(`function e(){}`, "e.min.js.map"),
			"/e.min.js.map": mapJSON(smap(t, `export const ready = true;`, `export function e(){ return 1 }`)),
		},
	}
	for name, routes := range cases {
		t.Run(name, func(t *testing.T) {
			srv := site(t, false, routes)
			requireKeys(t, run(t, JSSecrets{}, srv.URL))
		})
	}
}

func TestJSSecretsSourceMapDedup(t *testing.T) {
	gh := labfixture.MustSecret("github_pat", "sm4")
	// the same provider rule in two of the map's source files is reported once,
	// at the map URL.
	srv := site(t, false, map[string]http.HandlerFunc{
		"/":               html(`<!doctype html><title>t</title><script src="/app.min.js"></script>`),
		"/app.min.js":     jsMap(`function a(){}`, "app.min.js.map"),
		"/app.min.js.map": mapJSON(smap(t, `const a = "`+gh+`";`, `const b = "`+gh+`";`)),
	})
	fs := run(t, JSSecrets{}, srv.URL)
	requireKeys(t, fs, "secret_in_javascript") // exactly one
}
