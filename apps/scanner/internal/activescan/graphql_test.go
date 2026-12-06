package activescan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
)

// gqlLab: an open GraphQL endpoint, one with introspection disabled, a page
// that only mentions __schema, a JSON answer without a schema, a POST-only
// endpoint, and an endpoint named only in the page's script. Test scaffolding.
func gqlLab(t *testing.T, log *[]string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	jsonW := func(w http.ResponseWriter, status int, body string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
	open := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" { // discovery's own plain GET of a harvested URL is not the check's
			*log = append(*log, r.Method+" "+r.URL.Path+" "+r.URL.Query().Get("query"))
		}
		if r.Method != http.MethodGet || strings.Contains(strings.ToLower(r.URL.Query().Get("query")), "mutation") {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		jsonW(w, 200, `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/search?q=a">s</a>` +
			`<script>fetch("/internal/graphql-api", {method: "POST"})</script></body></html>`))
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>none</body></html>`))
	})
	mux.HandleFunc("/graphql", open)
	mux.HandleFunc("/internal/graphql-api", open)
	mux.HandleFunc("/api/graphql", func(w http.ResponseWriter, _ *http.Request) {
		jsonW(w, 400, `{"errors":[{"message":"GraphQL introspection has been disabled, but the requested query contained the field '__schema'."}]}`)
	})
	mux.HandleFunc("/v1/graphql", func(w http.ResponseWriter, _ *http.Request) {
		jsonW(w, 200, `{"data":{"__schema":null},"note":"queryType name Query"}`)
	})
	mux.HandleFunc("/graphql/v1", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><pre>{"data":{"__schema":{"queryType":{"name":"Query"}}}}</pre></body></html>`))
	})
	mux.HandleFunc("/gql", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			jsonW(w, 405, `{"errors":[{"message":"GET not supported"}]}`)
			return
		}
		jsonW(w, 200, `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestGraphQLIntrospection(t *testing.T) {
	var seen []string
	env := newEnv(t, gqlLab(t, &seen))
	fs, err := GraphQL{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fs {
		if f.FindingKey != "graphql_introspection_enabled" {
			t.Errorf("key %s", f.FindingKey)
		}
		got = append(got, f.Params["path"])
	}
	sort.Strings(got)
	// /api/graphql (disabled), /v1/graphql (no schema), /graphql/v1 (HTML) and /gql (POST
	// only: outside the GET-only check) are not reported
	if strings.Join(got, ",") != "/graphql,/internal/graphql-api" {
		t.Errorf("reported %v", got)
	}
	for _, s := range seen {
		if !strings.HasSuffix(s, " "+payload("graphql.introspect").Value) {
			t.Errorf("a request other than the catalogue query: %q", s)
		}
	}
}

func TestIntrospectedNeedsTheSchemaName(t *testing.T) {
	mk := func(status int, ct, body string) *active.Response {
		h := http.Header{}
		h.Set("Content-Type", ct)
		return &active.Response{Status: status, Header: h, Body: []byte(body)}
	}
	ok := `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`
	if _, yes := introspected(mk(200, "application/json; charset=utf-8", ok)); !yes {
		t.Error("an executed introspection query not recognised")
	}
	for name, r := range map[string]*active.Response{
		"html":        mk(200, "text/html", ok),
		"error":       mk(400, "application/json", ok),
		"empty name":  mk(200, "application/json", `{"data":{"__schema":{"queryType":{"name":""}}}}`),
		"null schema": mk(200, "application/json", `{"data":{"__schema":null}}`),
		"errors only": mk(200, "application/json", `{"errors":[{"message":"introspection disabled"}]}`),
		"not json":    mk(200, "application/json", `__schema queryType name Query`),
		"nil":         nil,
	} {
		if _, yes := introspected(r); yes {
			t.Errorf("%s: reported", name)
		}
	}
}
