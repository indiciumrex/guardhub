package activescan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
)

// listLab: lists filtered by an owner id that the app's own /api/me names for the caller.
// /api/orders?owner=<id> has no owner check (BOLA: any signed-in account reads any owner's list),
// /api/receipts?account=<id> is owner-checked (403), /api/activity?user=<id> is public (no sign-in
// needed), /api/team?org=<id> lists both accounts (shared), /api/directory (no owner id) lists
// both too. Only the orders list may be reported, and no
// owner id but the caller's own may ever be asked for.
func listLab(t *testing.T, requested *sync.Map) *httptest.Server {
	t.Helper()
	users := map[string]string{"a": "alice@example.test", "b": "bob@example.test"}
	ids := map[string]string{"alice@example.test": "1001", "bob@example.test": "1002"}
	owner := map[string]string{"1001": "alice@example.test", "1002": "bob@example.test"}
	js := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested.Store(r.URL.RequestURI(), true)
		me := ""
		if c, err := r.Cookie("sid"); err == nil {
			me = users[c.Value]
		}
		q := r.URL.Query()
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><script src="/static/app.js"></script></body></html>`))
			return
		case "/static/app.js":
			w.Header().Set("Content-Type", "text/javascript")
			_, _ = w.Write([]byte(`fetch("/api/me");`))
			return
		case "/api/activity": // public: anyone may read anyone's activity
			js(w, 200, map[string]any{"user": owner[q.Get("user")], "events": []string{"signed up"}})
			return
		}
		if me == "" {
			js(w, 401, map[string]string{"error": "sign in"})
			return
		}
		id := ids[me]
		switch r.URL.Path {
		case "/api/me":
			js(w, 200, map[string]any{"email": me, "links": map[string]string{
				"orders": "/api/orders?owner=" + id, "receipts": "/api/receipts?account=" + id,
				"activity": "/api/activity?user=" + id, "team": "/api/team?org=77",
				"directory": "/api/directory"}})
		case "/api/orders": // VULN: the owner filter is trusted, any signed-in account reads it
			o, ok := owner[q.Get("owner")]
			if !ok {
				o = me
			}
			js(w, 200, map[string]any{"owner": o, "orders": []map[string]string{{"no": "A-17", "total": "42.00 EUR"}}})
		case "/api/receipts": // owner-checked
			if q.Get("account") != id {
				js(w, 403, map[string]string{"error": "forbidden"})
				return
			}
			js(w, 200, map[string]any{"account": me, "receipts": []string{"card 4242"}})
		case "/api/team", "/api/directory": // both accounts, to either of them
			js(w, 200, map[string]any{"members": []string{"alice@example.test", "bob@example.test"}})
		default:
			js(w, 404, map[string]string{"error": "not found"})
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestIDORReportsOnlyTheOwnerFilteredListLeak(t *testing.T) {
	var requested sync.Map
	env := idorEnv(t, listLab(t, &requested), &active.RequestLog{})
	fs, err := IDOR{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fs {
		got = append(got, f.Params["path"]+"?"+f.Params["param"])
	}
	if strings.Join(got, " ") != "/api/orders?owner" {
		t.Fatalf("findings %v, want exactly the owner-filtered orders list", got)
	}
	// the owner-checked list was asked as B (and refused): the control is exercised
	if _, ok := requested.Load("/api/receipts?account=1001"); !ok {
		t.Error("the owner-checked receipts list was never requested: the control is not exercised")
	}
	// no owner id is ever guessed: only the caller's own id (1001) is asked for
	requested.Range(func(k, _ any) bool {
		if u := k.(string); strings.Contains(u, "1002") {
			t.Errorf("%s was requested: B's owner id was never named on A's pages", u)
		}
		return true
	})
}

func TestNamesObjectOwnerFilters(t *testing.T) {
	for raw, want := range map[string]string{
		"/api/orders?owner=1001":      "owner",
		"/api/orders?user=1001":       "user",
		"/api/orders?account=1001":    "account",
		"/api/orders?customer_id=7":   "customer_id",
		"/api/orders?owner=me":        "",
		"/api/orders?page=2":          "",
		"/api/orders?username=1001":   "",
		"/api/orders?ownership=1001":  "",
		"/api/orders?user=alice-1001": "",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		param, ok := namesObject(u)
		if (want != "") != ok || param != want {
			t.Errorf("%s: got %q,%v want %q", raw, param, ok, want)
		}
	}
}
