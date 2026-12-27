package checks

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// corsSite answers / with a hardened page and echoes Origin (with
// credentials) only when trust(origin) is true. It records every Origin sent.
func corsSite(t *testing.T, tls bool, trust func(origin, host string) bool) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		if o := r.Header.Get("Origin"); o != "" {
			mu.Lock()
			seen = append(seen, o)
			mu.Unlock()
			if trust(o, r.Host) {
				w.Header().Set("Access-Control-Allow-Origin", o)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
		}
		_, _ = io.WriteString(w, "<!doctype html><title>t</title>")
	})
	var srv *httptest.Server
	if tls {
		srv = httptest.NewTLSServer(h)
	} else {
		srv = httptest.NewServer(h)
	}
	t.Cleanup(srv.Close)
	return srv, &seen
}

func hostOf(t *testing.T, raw string) (host, hostPort string) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Hostname(), u.Host
}

func TestHTTPHardeningCORSAllowList(t *testing.T) {
	cases := []struct {
		name  string
		tls   bool
		trust func(o, host string) bool
		want  []string
	}{
		{"exact list only", true, func(o, h string) bool {
			return o == "https://"+h || o == "https://app.example.test"
		}, nil},
		{"starts with the site", true, func(o, h string) bool {
			host, _, _ := strings.Cut(h, ":")
			return strings.HasPrefix(o, "https://"+host)
		}, []string{"cors_lookalike_origin_with_credentials"}},
		{"ends with the site", true, strings.HasSuffix, []string{"cors_lookalike_origin_with_credentials"}},
		{"any subdomain (anchored)", true, func(o, h string) bool {
			return regexp.MustCompile(`^https://([a-z0-9-]+\.)*` + regexp.QuoteMeta(h) + `$`).MatchString(o)
		}, []string{"cors_subdomain_with_credentials"}},
		{"http and https", true, func(o, h string) bool {
			return o == "https://"+h || o == "http://"+h
		}, []string{"cors_http_origin_with_credentials"}},
		{"subdomains over both schemes", true, func(o, h string) bool {
			return regexp.MustCompile(`^https?://([a-z0-9-]+\.)*` + regexp.QuoteMeta(h) + `$`).MatchString(o)
		}, []string{"cors_http_origin_with_credentials", "cors_subdomain_with_credentials"}},
		// a plain-HTTP site is never asked about an http:// origin
		{"http site trusting http", false, func(o, h string) bool { return o == "http://"+h }, nil},
		// any origin: one finding, nothing else asked
		{"any origin", true, func(o, h string) bool { return o != "null" }, []string{"cors_any_origin_with_credentials"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := corsSite(t, tc.tls, tc.trust)
			got := keysOf(run(t, HTTPHardening{}, srv.URL))
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHTTPHardeningCORSOrigins(t *testing.T) {
	srv, seen := corsSite(t, true, func(string, string) bool { return false })
	run(t, HTTPHardening{}, srv.URL)
	host, hostPort := hostOf(t, srv.URL)
	want := []string{
		"https://guardhub-cors-check.invalid", "null",
		"https://" + host + ".guardhub-cors-check.invalid",
		"https://guardhub-cors-check" + hostPort,
		"https://guardhub-cors-check." + hostPort,
		"http://" + hostPort,
	}
	if strings.Join(*seen, " ") != strings.Join(want, " ") {
		t.Fatalf("origins sent:\n %v\nwant\n %v", *seen, want)
	}
	// the finding names the origin it was given
	srv2, _ := corsSite(t, true, func(o, h string) bool { return o == "http://"+h })
	fs := run(t, HTTPHardening{}, srv2.URL)
	_, hp2 := hostOf(t, srv2.URL)
	if f := findKey(t, fs, "cors_http_origin_with_credentials"); f.Params["origin"] != "http://"+hp2 {
		t.Fatalf("origin param %v", f.Params)
	}
}

func TestXFOFrameable(t *testing.T) {
	cases := []struct {
		values []string
		want   bool
	}{
		{[]string{"DENY"}, false},
		{[]string{"sameorigin"}, false},
		{[]string{"SAMEORIGIN", "SAMEORIGIN"}, false}, // a repeated header is one value
		{[]string{"SAMEORIGIN, sameorigin"}, false},
		{[]string{"SAMEORIGIN", "DENY"}, false},                         // conflicting: blocked
		{[]string{"DENY", "ALLOW-FROM https://partner.example"}, false}, // conflicting: blocked
		{[]string{"ALLOWALL", "ALLOW-FROM https://a.example"}, false},   // allowall among several blocks
		{[]string{"ALLOW-FROM https://partner.example"}, true},
		{[]string{"ALLOWALL"}, true},
		{[]string{"same-origin"}, true}, // not a value browsers know
		{[]string{"ALLOW-FROM https://a.example", "ALLOW-FROM https://b.example"}, true},
		{[]string{""}, false},
	}
	for _, c := range cases {
		if got := xfoFrameable(c.values); got != c.want {
			t.Errorf("%q: got %v, want %v", c.values, got, c.want)
		}
	}
}

func TestHTTPHardeningXFORepeated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Add("X-Frame-Options", "SAMEORIGIN")
		w.Header().Add("X-Frame-Options", "SAMEORIGIN")
		_, _ = io.WriteString(w, "<!doctype html><title>t</title>")
	}))
	defer srv.Close()
	if fs := run(t, HTTPHardening{}, srv.URL); hasKey(fs, "xfo_ineffective") {
		t.Fatalf("repeated SAMEORIGIN reported: %v", keysOf(fs))
	}
}

func TestHTTPHardeningReferrerMeta(t *testing.T) {
	cases := []struct {
		header, body string
		want         bool
	}{
		{"unsafe-url", "<!doctype html><title>t</title>", true},
		// the page's meta replaces the header's policy
		{"unsafe-url", `<!doctype html><head><meta name="referrer" content="no-referrer"></head>`, false},
		{"strict-origin-when-cross-origin", `<!doctype html><meta name="referrer" content="unsafe-url">`, true},
		{"", `<!doctype html><meta name="Referrer" content="always">`, true}, // legacy value
		{"", `<!doctype html><meta name="referrer" content="never">`, false},
		// the last valid meta wins; an unknown value changes nothing
		{"", `<meta name="referrer" content="unsafe-url"><meta name="referrer" content="origin">`, false},
		{"", `<meta name="referrer" content="origin"><meta name="referrer" content="unsafe-url">`, true},
		{"unsafe-url", `<meta name="referrer" content="bogus">`, true},
		// only name="referrer" counts; a comment is not an element
		{"", `<meta property="referrer" content="unsafe-url"><!-- <meta name="referrer" content="unsafe-url"> -->`, false},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
			if c.header != "" {
				w.Header().Set("Referrer-Policy", c.header)
			}
			_, _ = io.WriteString(w, c.body)
		}))
		fs := run(t, HTTPHardening{}, srv.URL)
		srv.Close()
		if got := hasKey(fs, "referrer_policy_unsafe_url"); got != c.want {
			t.Errorf("header %q body %q: got %v, want %v", c.header, c.body, got, c.want)
		}
	}
}

func TestScriptWeaknessesWildcardHost(t *testing.T) {
	for csp, want := range map[string]string{
		"script-src 'self' https://*":                            "script-src https://*",
		"script-src 'self' HTTP://*":                             "script-src http://*",
		"script-src 'self' https://*.example.com":                "",
		"script-src 'nonce-abcdefgh' 'strict-dynamic' https://*": "",
		// 'strict-dynamic' alone also disables 'unsafe-inline' (CSP3 §6.7.3.3): nothing runs
		"script-src 'strict-dynamic' 'unsafe-inline' https:": "",
	} {
		if got := strings.Join(scriptWeaknesses(parseCSP(csp)), "; "); got != want {
			t.Errorf("%q: got %q, want %q", csp, got, want)
		}
	}
}
