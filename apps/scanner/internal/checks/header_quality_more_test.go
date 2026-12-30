package checks

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

const strictTail = "; base-uri 'none'; object-src 'none'; require-trusted-types-for 'script'"

func TestHeaderQualityNonceReused(t *testing.T) {
	// the same nonce on every answer
	requireKeys(t, run(t, HeaderQuality{}, hqSite(t, map[string]string{
		"Content-Security-Policy": "script-src 'nonce-St4ticN0nce99' 'strict-dynamic'" + strictTail}, "")),
		"csp_nonce_reused")
	// a fixed nonce in <meta> only
	requireKeys(t, run(t, HeaderQuality{}, hqSite(t, nil,
		`<!doctype html><meta http-equiv="Content-Security-Policy" content="script-src 'nonce-St4ticN0nce99' 'strict-dynamic'`+strictTail+`"><title>t</title>`)),
		"csp_nonce_reused")
	// default-src is the effective script directive when script-src is absent
	requireKeys(t, run(t, HeaderQuality{}, hqSite(t, map[string]string{
		"Content-Security-Policy": "default-src 'self' 'nonce-St4ticN0nce99'" + strictTail}, "")),
		"csp_nonce_reused")
}

func TestHeaderQualityNonceFresh(t *testing.T) {
	// a new nonce per response, header and meta
	requireKeys(t, run(t, HeaderQuality{}, hqSite(t, map[string]string{
		"Content-Security-Policy": "script-src 'nonce-{nonce}' 'strict-dynamic'" + strictTail}, "")))
	requireKeys(t, run(t, HeaderQuality{}, hqSite(t, nil,
		`<!doctype html><meta http-equiv="Content-Security-Policy" content="script-src 'nonce-{nonce}' 'strict-dynamic'`+strictTail+`"><title>t</title>`)))
	// a fixed nonce in style-src only is not a script nonce
	requireKeys(t, run(t, HeaderQuality{}, hqSite(t, map[string]string{
		"Content-Security-Policy": "script-src 'nonce-{nonce}' 'strict-dynamic'; style-src 'nonce-St4ticN0nce99'" + strictTail}, "")))
	// no nonce at all: no second plain request (the merged CORS tests' Origin GETs aside)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") == "" {
			hits.Add(1)
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Permissions-Policy", "geolocation=()")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'")
		_, _ = io.WriteString(w, "<!doctype html><title>t</title>")
	}))
	t.Cleanup(srv.Close)
	requireKeys(t, run(t, HeaderQuality{}, srv.URL))
	if n := hits.Load(); n != 1 {
		t.Errorf("a policy without nonces made %d plain requests, want 1", n)
	}
}

func TestHeaderQualityNonceReusedNeedsSameAnswer(t *testing.T) {
	// the second answer is not an HTML page: nothing can be compared
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Permissions-Policy", "geolocation=()")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		if n.Add(1) > 1 {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Security-Policy", "script-src 'nonce-St4ticN0nce99' 'strict-dynamic'"+strictTail)
			_, _ = io.WriteString(w, `{"busy":true}`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "script-src 'nonce-St4ticN0nce99' 'strict-dynamic'"+strictTail)
		_, _ = io.WriteString(w, "<!doctype html><title>t</title>")
	}))
	t.Cleanup(srv.Close)
	requireKeys(t, run(t, HeaderQuality{}, srv.URL))
}

func TestHeaderQualityNonceShort(t *testing.T) {
	cases := []struct {
		csp  string
		want bool
	}{
		{"script-src 'nonce-{nonce}' 'nonce-ab12cd' 'strict-dynamic'" + strictTail, true},
		{"script-src 'nonce-{nonce}' 'strict-dynamic'; style-src 'nonce-x1'" + strictTail, true}, // any directive, as CSP Evaluator
		{"script-src 'nonce-{nonce}' 'strict-dynamic'; style-src 'nonce-12345678'" + strictTail, false},
		{"script-src 'nonce-{nonce}' 'strict-dynamic'" + strictTail, false},
	}
	for _, tc := range cases {
		fs := run(t, HeaderQuality{}, hqSite(t, map[string]string{"Content-Security-Policy": tc.csp}, ""))
		if got := hasKey(fs, "csp_nonce_short"); got != tc.want {
			t.Errorf("%q: csp_nonce_short=%v, want %v (%v)", tc.csp, got, tc.want, keysOf(fs))
		}
	}
}

func TestHeaderQualityStrictDynamicAlone(t *testing.T) {
	cases := []struct {
		csp  string
		want bool
	}{
		{"script-src 'strict-dynamic' 'self' https:; object-src 'none'; base-uri 'none'", true},
		{"default-src 'self' 'strict-dynamic'; object-src 'none'", true},
		{"script-src 'strict-dynamic' 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='" + strictTail, false},
		{"script-src 'nonce-{nonce}' 'strict-dynamic'" + strictTail, false},
		// strict-dynamic only in style-src means nothing; script-src has none
		{"script-src 'self'; style-src 'strict-dynamic'; object-src 'none'", false},
		// default-src does not apply when script-src exists
		{"default-src 'strict-dynamic'; script-src 'self'; object-src 'none'", false},
	}
	for _, tc := range cases {
		fs := run(t, HeaderQuality{}, hqSite(t, map[string]string{"Content-Security-Policy": tc.csp}, ""))
		if got := hasKey(fs, "csp_strict_dynamic_without_nonce"); got != tc.want {
			t.Errorf("%q: csp_strict_dynamic_without_nonce=%v, want %v (%v)", tc.csp, got, tc.want, keysOf(fs))
		}
	}
}

func TestHeaderQualityIsolationValues(t *testing.T) {
	cases := []struct {
		coop, corp string
		want       []string
	}{
		{"same-origin-only", "", []string{"coop_invalid"}},
		{"same-origin", "same-domain", []string{"corp_invalid"}},
		{"allow-popups", "same site", []string{"coop_invalid", "corp_invalid"}},
		// valid values, parameters and case are not reported
		{`same-origin; report-to="coop"`, "cross-origin", nil},
		{"same-origin-allow-popups", "Same-Site", nil},
		{"noopener-allow-popups", " same-origin ", nil},
		{"unsafe-none", "", nil},
		// a repeated COOP header is one comma-joined value to a browser: ignored
		{"same-origin\nsame-origin", "", []string{"coop_invalid"}},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Permissions-Policy", "geolocation=()")
			for _, v := range strings.Split(tc.coop, "\n") {
				w.Header().Add("Cross-Origin-Opener-Policy", v)
			}
			if tc.corp != "" {
				w.Header().Set("Cross-Origin-Resource-Policy", tc.corp)
			}
			_, _ = io.WriteString(w, "<!doctype html><title>t</title>")
		}))
		fs := run(t, HeaderQuality{}, srv.URL)
		srv.Close()
		for _, k := range []string{"coop_invalid", "corp_invalid", "coop_missing"} {
			want := false
			for _, w := range tc.want {
				want = want || w == k
			}
			if hasKey(fs, k) != want {
				t.Errorf("COOP %q CORP %q: %s=%v, want %v (%v)", tc.coop, tc.corp, k, !want, want, keysOf(fs))
			}
		}
	}
}

func hasKey(fs []evidence.Finding, key string) bool {
	for _, f := range fs {
		if f.FindingKey == key {
			return true
		}
	}
	return false
}
