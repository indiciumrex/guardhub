package activescan

import (
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
)

// headlines builds a block of n distinct words for one rotation variant.
func headlines(variant string, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "<li>%s headline%d story%s%d</li>", variant, i, variant, i)
	}
	return b.String()
}

// newsServer: a paginated news list (/news?sayfa=2) that does NOT use the parameter in any
// query (it is cast to an integer), but whose content rotates on its own: next(i) picks the
// headline block for the i-th request to /news. Any finding on it is a false positive.
func newsServer(t *testing.T, next func(i int) string) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	n := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/news?sayfa=2">older news</a></body></html>`))
	})
	mux.HandleFunc("/news", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		i := n
		n++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body><h1>Haberler</h1><ul>" + next(i) + "</ul><p>sayfa 2</p></body></html>"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func sqliFindings(t *testing.T, srv *httptest.Server) []string {
	t.Helper()
	scope, err := active.NewScope(srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	lim := active.DefaultLimits()
	lim.RPS = 1000 // the pacing is not under test
	cl, err := active.NewClient(active.Options{Scope: scope, Kill: &active.StaticKill{}, Log: &active.RequestLog{},
		Timeout: 3 * time.Second, AllowPrivateHosts: []string{"127.0.0.1"}, Limits: lim})
	if err != nil {
		t.Fatal(err)
	}
	fs, _, _ := Run(context.Background(), cl, scope, []string{"active_sqli"}, nil, nil, active.Credentials{}, nil, nil)
	var out []string
	for _, f := range fs {
		out = append(out, f.Params["path"]+"?"+f.Params["param"]+" "+f.Params["technique"])
	}
	return out
}

// A two-state rotation that flips on every request: the true condition always lands on one
// state and the false one on the other (the sunizeka.net pattern, 2026-12-13). Not SQL.
func TestSQLiBooleanIgnoresContentThatRotatesPerRequest(t *testing.T) {
	a, b := headlines("A", 30), headlines("B", 30)
	srv := newsServer(t, func(i int) string {
		if i%2 == 0 {
			return a
		}
		return b
	})
	if fs := sqliFindings(t, srv); len(fs) != 0 {
		t.Fatalf("rotating content reported as SQL injection: %v", fs)
	}
}

// Random rotation between several blocks, many seeds: never a finding.
func TestSQLiBooleanIgnoresRandomRotation(t *testing.T) {
	blocks := []string{headlines("A", 30), headlines("B", 30), headlines("C", 30)}
	for seed := int64(0); seed < 40; seed++ {
		r := rand.New(rand.NewSource(seed))
		srv := newsServer(t, func(int) string { return blocks[r.Intn(len(blocks))] })
		if fs := sqliFindings(t, srv); len(fs) != 0 {
			t.Fatalf("seed %d: rotating content reported as SQL injection: %v", seed, fs)
		}
	}
}

// A real blind injection on a page that also rotates a small sidebar: the row the true
// condition keeps is still found (the rotation is far smaller than the row's difference).
func TestSQLiBooleanStillFindsARowOnADynamicPage(t *testing.T) {
	var mu sync.Mutex
	n := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/order?id=1">order</a></body></html>`))
	})
	mux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		side := fmt.Sprintf("<aside>visitor%d</aside>", n%3)
		n++
		mu.Unlock()
		id := r.URL.Query().Get("id")
		body := "<p>We could not find that order</p>"
		if id == "1" || strings.HasSuffix(id, "7=7") {
			body = "<p>Order contents: apples pears plums cherries grapes</p>"
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body><h1>Order</h1>" + body + side + "</body></html>"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	fs := sqliFindings(t, srv)
	if len(fs) != 1 || fs[0] != "/order?id boolean" {
		t.Fatalf("findings = %v, want the boolean injection on /order?id", fs)
	}
}
