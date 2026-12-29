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

func TestHarvestJSON(t *testing.T) {
	origin, _ := url.Parse("http://app.test")
	base, _ := url.Parse("http://app.test/api/invoices")
	body := `{"/api/name-not-value":"x","data":[{"id":7101,"href":"/api/invoices/7101","owner":"alice@example.test"},
	  {"links":{"self":"http://app.test/api/notes/3f2a6c1e-8b4d-4e7a-9c11-2b5d7e9f0a13"}},
	  {"tpl":"/api/invoices/{id}","tpl2":"/api/invoices/:id","tpl3":"/api/invoices/${id}"},
	  {"other":"https://cdn.example/x.json","proto":"//app.test/api/p","rel":"api/relative","dup":"/api/invoices/7101"}],
	  "next":"/api/invoices?page=2","n":["/api/tags/9", 5, true, null]}`
	var got []string
	for _, u := range harvestJSON(origin, base, []byte(body)) {
		got = append(got, u.RequestURI())
	}
	want := []string{"/api/invoices/7101", "/api/notes/3f2a6c1e-8b4d-4e7a-9c11-2b5d7e9f0a13", "/api/invoices?page=2", "/api/tags/9"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("harvestJSON = %v, want %v", got, want)
	}
	if len(harvestJSON(origin, base, []byte("<html>not json</html>"))) != 0 {
		t.Fatal("a non-JSON body named links")
	}
	var many []string
	for i := 0; i < 100; i++ {
		many = append(many, `"/api/x/`+strings.Repeat("a", i%5+1)+`/`+string(rune('a'+i%26))+`"`)
	}
	if n := len(harvestJSON(origin, base, []byte("["+strings.Join(many, ",")+"]"))); n > jsonMaxLinks {
		t.Fatalf("%d links from one response, cap is %d", n, jsonMaxLinks)
	}
}

// spaLab: a single-page app. Its HTML names no object; its script names the list endpoint;
// the list (scoped to the caller) names each object by href. /api/invoices/N has no owner check
// (IDOR), /api/cards/N is owner-checked (404), /api/folders/N is shared by both accounts,
// /api/guides/N is public. Templates, member names and the delete link must never be requested.
func spaLab(t *testing.T, requested *sync.Map) *httptest.Server {
	t.Helper()
	users := map[string]string{"a": "alice@example.test", "b": "bob@example.test"}
	ids := map[string]string{"alice@example.test": "1", "bob@example.test": "2"}
	owner := map[string]string{"1": "alice@example.test", "2": "bob@example.test"}
	user := func(r *http.Request) string {
		c, err := r.Cookie("sid")
		if err != nil {
			return ""
		}
		return users[c.Value]
	}
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		requested.Store(r.URL.RequestURI(), true)
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><div id="app"></div><script src="/static/app.js"></script></body></html>`))
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		_, _ = w.Write([]byte("const api = {list: \"/api/invoices\"}; const one = id => `/api/invoices/${id}`; fetch(api.list);"))
	})
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		requested.Store(r.URL.RequestURI(), true)
		me := user(r)
		if me == "" {
			w.WriteHeader(http.StatusUnauthorized)
			js(w, map[string]string{"error": "sign in"})
			return
		}
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		switch {
		case r.URL.Path == "/api/invoices":
			id := ids[me]
			js(w, map[string]any{"me": me, "items": []map[string]any{
				{"id": id, "href": "/api/invoices/" + id, "card": "/api/cards/" + id},
				{"folder": "/api/folders/77", "guide": "/api/guides/5", "tpl": "/api/invoices/{id}"},
				{"remove": "/api/invoices/" + id + "/delete"},
			}, "/api/member-name": true})
		case len(parts) == 3 && parts[1] == "invoices": // VULN: no owner check
			o, ok := owner[parts[2]]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				js(w, map[string]string{"error": "not found"})
				return
			}
			js(w, map[string]string{"invoice": parts[2], "owner": o, "total": "42.00 EUR", "lines": "3 x widget"})
		case len(parts) == 3 && parts[1] == "cards": // owner-checked
			if owner[parts[2]] != me {
				w.WriteHeader(http.StatusNotFound)
				js(w, map[string]string{"error": "not found"})
				return
			}
			js(w, map[string]string{"card": parts[2], "owner": me, "last4": "4242"})
		case len(parts) == 3 && parts[1] == "folders": // shared by both
			js(w, map[string]any{"folder": parts[2], "members": []string{"alice@example.test", "bob@example.test"}})
		default:
			w.WriteHeader(http.StatusNotFound)
			js(w, map[string]string{"error": "not found"})
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestIDORFollowsJSONAPILinks(t *testing.T) {
	var requested sync.Map
	log := &active.RequestLog{}
	env := idorEnv(t, spaLab(t, &requested), log)
	fs, err := IDOR{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fs {
		got = append(got, f.Params["path"])
	}
	if strings.Join(got, " ") != "/api/invoices/1" {
		t.Fatalf("findings %v, want exactly /api/invoices/1", got)
	}
	for _, never := range []string{"/api/invoices/%7Bid%7D", "/api/invoices/{id}", "/api/invoices/$%7Bid%7D", "/api/member-name", "/api/invoices/1/delete", "/api/invoices/2"} {
		if _, ok := requested.Load(never); ok {
			t.Fatalf("%s was requested: a template, a member name, a state-changing link or a guessed id", never)
		}
	}
	if _, ok := requested.Load("/api/invoices/1"); !ok {
		t.Fatal("the object URL the list named was not requested")
	}
}

func TestSharedDiscoveryDoesNotFollowJSON(t *testing.T) {
	var requested sync.Map
	env := idorEnv(t, spaLab(t, &requested), &active.RequestLog{})
	if _, _, err := DiscoverAs(context.Background(), env.Client, env.Origin, nil, DiscoveryLimits{}, env.SessionA); err != nil {
		t.Fatal(err)
	}
	if _, ok := requested.Load("/api/invoices/1"); ok {
		t.Fatal("the shared discovery followed a JSON link: only IDOR's own crawl may")
	}
}
