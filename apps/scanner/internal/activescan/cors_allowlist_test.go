package activescan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
)

// A lax allow-list: a prefix match and a suffix match on the site's name are look-alikes (high),
// a match on any subdomain is reported on its own (low); an exact list, the site's own origin
// and a grant without credentials are not findings. Every Origin sent is the canary, null, or
// one of the reviewed shapes built from the request's own host.
func TestCORSLaxAllowList(t *testing.T) {
	var mu sync.Mutex
	var origins []string
	var quietAsked []string
	grantAs := func(ok func(origin, host string) bool, creds, vary bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			o := r.Header.Get("Origin")
			mu.Lock()
			origins = append(origins, o)
			if !vary && o != "" {
				quietAsked = append(quietAsked, o)
			}
			mu.Unlock()
			if vary {
				w.Header().Set("Vary", "Origin") // a dynamic allow-list says so (Express cors, Spring)
			}
			if o != "" && ok(o, r.Host) {
				w.Header().Set("Access-Control-Allow-Origin", o)
				if creds {
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		}
	}
	grant := func(ok func(origin, host string) bool, creds bool) http.HandlerFunc { return grantAs(ok, creds, true) }
	hostname := func(host string) string { return strings.Split(host, ":")[0] }
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<a href="/api/quiet?v=1">q</a><a href="/api/exact?v=1">a</a><a href="/api/self?v=1">b</a><a href="/api/nocred?v=1">c</a>` +
			`<a href="/api/prefix?v=1">d</a><a href="/api/suffix?v=1">e</a><a href="/api/sub?v=1">f</a>`))
	})
	mux.HandleFunc("/api/prefix", grant(func(o, h string) bool { return strings.HasPrefix(o, "http://"+hostname(h)) }, true))
	mux.HandleFunc("/api/suffix", grant(strings.HasSuffix, true))
	mux.HandleFunc("/api/sub", grant(func(o, h string) bool { return strings.HasSuffix(o, "."+h) }, true))
	mux.HandleFunc("/api/exact", grant(func(o, h string) bool { return o == "http://partner."+h }, true))
	mux.HandleFunc("/api/self", grant(func(o, h string) bool { return o == "http://"+h }, true))
	mux.HandleFunc("/api/nocred", grant(strings.HasSuffix, false))
	// a suffix match that never says it varies by Origin: not probed past canary and null (a
	// documented recall limit that keeps the probes off ordinary pages)
	mux.HandleFunc("/api/quiet", grantAs(strings.HasSuffix, true, false))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	fs, err := CORS{}.Run(context.Background(), newEnv(t, srv))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fs {
		got = append(got, f.Params["path"]+"="+f.FindingKey)
	}
	sort.Strings(got)
	want := "/api/prefix=cors_lookalike_origin_reflected /api/sub=cors_subdomain_origin_reflected /api/suffix=cors_lookalike_origin_reflected"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v\nwant %s", got, want)
	}
	if len(quietAsked) != 2 {
		t.Errorf("an endpoint without Vary: Origin got %d Origins %v, want only the canary and null", len(quietAsked), quietAsked)
	}
	host := strings.TrimPrefix(srv.URL, "http://")
	allowed := map[string]bool{"https://gh-canary.invalid": true, "null": true,
		"http://" + hostname(host) + ".gh-canary.invalid": true, "http://ghcanary" + host: true, "http://gh-canary." + host: true}
	for _, o := range origins {
		if o != "" && !allowed[o] {
			t.Errorf("Origin %q sent: not the canary, null or a reviewed shape of the site's own host", o)
		}
	}
}
