package activescan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
)

// spaServer is a single-page-app-shaped target: the home page links to nothing
// useful, and its API is named only in JavaScript — one endpoint in an inline
// <script>, another in a same-origin script file. Alongside them sit three
// traps that discovery must NOT turn into a request: a cross-origin URL, a
// logout link, and a template literal with a dynamic ${...} segment.
func spaServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<!doctype html><html><head>` +
			`<script src="/static/app.js"></script>` +
			`<script>
			  const api = "/api/notes?id=1";
			  const away = "https://evil.example/steal?c=1";
			  const bye = "/account/logout?token=abc";
			  const dyn = ` + "`/api/${userId}/thing`" + `;
			  fetch(api);
			</script>` +
			`</head><body><a href="/about">about</a></body></html>`))
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(`export const profile = () => fetch("/api/profile?uid=7");`))
	})
	mux.HandleFunc("/api/notes", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>note: " + r.URL.Query().Get("id") + "</body></html>")) // unencoded
	})
	mux.HandleFunc("/api/profile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>user: " + r.URL.Query().Get("uid") + "</body></html>")) // unencoded
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>about</body></html>`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func discover(t *testing.T, srv *httptest.Server) ([]Point, []Page, *active.RequestLog) {
	t.Helper()
	origin, _ := url.Parse(srv.URL)
	scope, err := active.NewScope(srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	log := &active.RequestLog{}
	cl, err := active.NewClient(active.Options{Scope: scope, Kill: &active.StaticKill{}, Log: log,
		Timeout: 3 * time.Second, AllowPrivateHosts: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	pts, pages, err := Discover(context.Background(), cl, origin, nil, DiscoveryLimits{})
	if err != nil {
		t.Fatal(err)
	}
	return pts, pages, log
}

// Discovery reaches the API named only in JavaScript — both the inline-script
// endpoint and the one in a same-origin script file — and turns each query
// parameter into an injection point.
func TestDiscoverHarvestsJSEndpoints(t *testing.T) {
	pts, _, _ := discover(t, spaServer(t))
	got := map[string]bool{}
	for _, p := range pts {
		got[p.Key()] = true
	}
	for _, want := range []string{"/api/notes?id", "/api/profile?uid"} {
		if !got[want] {
			t.Errorf("JS-only endpoint not discovered: %s (points: %v)", want, keysOf(pts))
		}
	}
}

// The traps never become injection points, and discovery never requests them:
// a cross-origin URL (out of scope), a logout link (do-no-harm), and the
// dynamic path of a template literal (not a real endpoint).
func TestDiscoverJSSafety(t *testing.T) {
	pts, _, log := discover(t, spaServer(t))
	for _, p := range pts {
		if p.URL.Path == "/account/logout" {
			t.Errorf("logout became an injection point: %s", p.Key())
		}
	}
	// Discovery is same-origin by construction, so a request is observable only by
	// its path. The cross-origin trap (/steal) and logout are dropped before any
	// request; the template literal produces no URL at all (its ${...} breaks the
	// path, and a backtick string is never matched).
	for _, e := range log.Entries() {
		switch e.Path {
		case "/steal":
			t.Errorf("discovery requested the cross-origin trap path: %s", e.Path)
		case "/account/logout":
			t.Errorf("discovery requested a logout link: %s", e.Path)
		case "/api/${userId}/thing", "/api/%24%7BuserId%7D/thing":
			t.Errorf("discovery requested a template-literal path: %s", e.Path)
		}
	}
}

// harvestJS keeps same-origin path-like literals and drops the rest, without
// opening any connection.
func TestHarvestJS(t *testing.T) {
	origin, _ := url.Parse("https://app.example")
	js := `var a="/api/x?q=1"; var b='/v1/users/5'; var c="https://app.example/graphql";` +
		`var d="https://other.example/y"; var e="not a url"; var f="/img/logo.png";` +
		"var g=`/api/${id}/z`; var h=\"/\";"
	got := map[string]bool{}
	for _, u := range harvestJS(origin, origin, js) {
		got[u.Path+"?"+sortedKeys(u.Query())] = true
	}
	wantIn := []string{"/api/x?q", "/v1/users/5?", "/graphql?"}
	for _, w := range wantIn {
		if !got[w] {
			t.Errorf("harvestJS dropped a same-origin endpoint: %s (got %v)", w, got)
		}
	}
	// harvestJS itself does not filter assets/unsafe (the enqueue path does), but
	// cross-origin and non-URL strings are never emitted.
	for k := range got {
		if k == "/y?" {
			t.Errorf("harvestJS kept a cross-origin path")
		}
	}
}

func keysOf(pts []Point) []string {
	out := make([]string, 0, len(pts))
	for _, p := range pts {
		out = append(out, p.Key())
	}
	return out
}
