package checks

import (
	"net/http"
	"strings"
	"testing"

	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// What graphql-js / graphql-core servers answer to the check's three queries.
const (
	gqlTypename      = `{"data":{"__typename":"Query"}}`
	gqlSchema        = `{"data":{"__schema":{"types":[{"name":"Query"},{"name":"Product"},{"name":"String"},{"name":"__Schema"},{"name":"__Type"}]}}}`
	gqlIntroOff      = `{"errors":[{"message":"GraphQL introspection has been disabled, but the requested query contained the field '__schema'.","locations":[{"line":1,"column":7}]}]}`
	gqlIntroOffSugg  = `{"errors":[{"message":"GraphQL introspection has been disabled, but the requested query contained the field '__schema'."},{"message":"Cannot query field 'directive' on type '__Schema'. Did you mean 'directives'?"}]}`
	gqlIntroOffMasks = `{"errors":[{"message":"GraphQL introspection has been disabled, but the requested query contained the field '__schema'."},{"message":"Cannot query field 'directive' on type '__Schema'."}]}`
)

// GraphiQL 3's CDN example page and GraphQL Playground's middleware page (abridged).
const (
	graphiqlPage = `<!doctype html><html><head><title>GraphiQL</title>` +
		`<link rel="stylesheet" href="https://unpkg.com/graphiql@3/graphiql.min.css" /></head>` +
		`<body><div id="graphiql">Loading...</div>` +
		`<script src="https://unpkg.com/graphiql@3/graphiql.min.js" type="application/javascript"></script>` +
		`<script>const fetcher = GraphiQL.createFetcher({ url: '/graphql' });` +
		`ReactDOM.createRoot(document.getElementById('graphiql')).render(React.createElement(GraphiQL, { fetcher }));</script></body></html>`
	playgroundPage = `<!DOCTYPE html><html><head><meta charset=utf-8/><title>GraphQL Playground</title>` +
		`<link rel="stylesheet" href="//cdn.jsdelivr.net/npm/graphql-playground-react/build/static/css/index.css" />` +
		`<script src="//cdn.jsdelivr.net/npm/graphql-playground-react/build/static/js/middleware.js"></script></head>` +
		`<body><div id="root"></div><script>window.addEventListener('load', function (event) {` +
		`GraphQLPlayground.init(document.getElementById('root'), { endpoint: '/graphql' }) })</script></body></html>`
	sandboxPage = `<!DOCTYPE html><html><head><title>Apollo Server</title></head><body><div id="embeddableSandbox"></div>` +
		`<script src="https://embeddable-sandbox.cdn.apollographql.com/_latest/embeddable-sandbox.umd.production.min.js"></script>` +
		`<script>new window.EmbeddedSandbox({ target: "#embeddableSandbox", initialEndpoint: location.href });</script></body></html>`
	// A documentation page that quotes every marker as text: never an IDE.
	docsPage = `<!doctype html><html><head><title>API docs</title></head><body><h1>Our GraphQL API</h1>` +
		`<p>In development we serve GraphiQL and GraphQL Playground. Example setup:</p><pre>` +
		`&lt;script src="https://unpkg.com/graphiql@3/graphiql.min.js"&gt;&lt;/script&gt; GraphiQL.createFetcher({url}) ` +
		`GraphQLPlayground.init(root) new window.EmbeddedSandbox({}) AltairGraphQL.init()</pre>` +
		`<!-- <script src="/graphiql.min.js"></script> --><a href="/graphiql.min.js">download</a></body></html>`
)

func TestGraphQLMatchers(t *testing.T) {
	if _, ok := typenameAnswered(resp(200, "application/json", gqlTypename)); !ok {
		t.Fatal("__typename answer not recognised")
	}
	if _, ok := typenameAnswered(resp(200, "application/graphql-response+json; charset=utf-8", gqlTypename)); !ok {
		t.Fatal("__typename answer (GraphQL-over-HTTP media type) not recognised")
	}
	for name, r := range map[string]*probe.Response{
		"HTML quoting the answer": resp(200, "text/html", gqlTypename),
		"error answer":            resp(400, "application/json", `{"errors":[{"message":"Must provide query string."}]}`),
		"empty typename":          resp(200, "application/json", `{"data":{"__typename":""}}`),
		"a REST API's JSON":       resp(200, "application/json", `{"status":"ok","data":[1,2]}`),
		"500 with the shape":      resp(500, "application/json", gqlTypename),
	} {
		if _, ok := typenameAnswered(r); ok {
			t.Errorf("typename matched a look-alike: %s", name)
		}
	}

	if n, ok := schemaAnswered(resp(200, "application/json", gqlSchema)); !ok || n != 5 {
		t.Fatalf("schema answer not recognised (n=%d)", n)
	}
	for name, r := range map[string]*probe.Response{
		"introspection disabled":       resp(400, "application/json", gqlIntroOff),
		"types without the __Schema":   resp(200, "application/json", `{"data":{"__schema":{"types":[{"name":"Query"}]}}}`),
		"a page quoting a schema":      resp(200, "text/html", gqlSchema),
		"null schema (resolver-level)": resp(200, "application/json", `{"data":{"__schema":null}}`),
	} {
		if _, ok := schemaAnswered(r); ok {
			t.Errorf("schema matched a look-alike: %s", name)
		}
	}

	if _, ok := suggestionAnswered(resp(400, "application/json", gqlIntroOffSugg)); !ok {
		t.Fatal("suggestion in the second error not recognised")
	}
	for name, r := range map[string]*probe.Response{
		"suggestions masked":           resp(400, "application/json", gqlIntroOffMasks),
		"only the introspection error": resp(400, "application/json", gqlIntroOff),
		"HTML help page":               resp(200, "text/html", `<p>Did you mean "directives"?</p>`),
		"a suggestion about another field": resp(400, "application/json",
			`{"errors":[{"message":"Unknown argument 'id'. Did you mean 'ids'?"}]}`),
	} {
		if _, ok := suggestionAnswered(r); ok {
			t.Errorf("suggestion matched a look-alike: %s", name)
		}
	}

	for page, want := range map[string]string{graphiqlPage: "GraphiQL", playgroundPage: "GraphQL Playground", sandboxPage: "Apollo Sandbox"} {
		if got, _, ok := ideServed(resp(200, "text/html; charset=utf-8", page)); !ok || got != want {
			t.Errorf("IDE page not recognised: want %s, got %q", want, got)
		}
	}
	for name, r := range map[string]*probe.Response{
		"docs quoting every marker": resp(200, "text/html", docsPage),
		"IDE page served as text":   resp(200, "text/plain", graphiqlPage),
		"IDE page behind a 401":     resp(401, "text/html", graphiqlPage),
		"the JSON endpoint answer":  resp(200, "application/json", gqlTypename),
		"a plain SPA shell":         resp(200, "text/html", spaShell),
	} {
		if p, _, ok := ideServed(r); ok {
			t.Errorf("IDE matched a look-alike: %s (%s)", name, p)
		}
	}
}

// gqlServer answers the check's queries like a graphql-js server: introspection
// on/off, suggestions on/off, an IDE page for Accept: text/html, or POST only.
func gqlServer(intro, suggest bool, ide string, postOnly bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
			return
		}
		if postOnly {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte(`{"errors":[{"message":"GraphQL only accepts POST requests."}]}`))
			return
		}
		q := r.URL.Query().Get("query")
		if q == "" && ide != "" && strings.Contains(r.Header.Get("Accept"), "text/html") {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(ide))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case q == gqlTypenameQuery:
			_, _ = w.Write([]byte(gqlTypename))
		case q == gqlSchemaQuery && intro:
			_, _ = w.Write([]byte(gqlSchema))
		case q == gqlSchemaQuery:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(gqlIntroOff))
		case q == gqlSuggestQuery && suggest:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(gqlIntroOffSugg))
		case q == gqlSuggestQuery:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(gqlIntroOffMasks))
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":[{"message":"Must provide query string."}]}`))
		}
	}
}

func TestGraphQLExposureRun(t *testing.T) {
	c := GraphQLExposure{}
	open := site(t, false, map[string]http.HandlerFunc{"/graphql": gqlServer(true, true, graphiqlPage, false)})
	requireKeys(t, run(t, c, open.URL), "graphql_ide_exposed", "graphql_introspection_enabled")
	f := findKey(t, run(t, c, open.URL), "graphql_ide_exposed")
	if f.Params["product"] != "GraphiQL" || f.Params["path"] != "/graphql" {
		t.Errorf("IDE params = %v", f.Params)
	}

	// introspection off, suggestions on: the suggestion is reported (no IDE here)
	sugg := site(t, false, map[string]http.HandlerFunc{"/api/graphql": gqlServer(false, true, "", false)})
	requireKeys(t, run(t, c, sugg.URL), "graphql_field_suggestions")

	// hardened: introspection off, suggestions masked, no IDE
	hard := site(t, false, map[string]http.HandlerFunc{"/graphql": gqlServer(false, false, "", false)})
	requireKeys(t, run(t, c, hard.URL))

	// POST only: outside the check (GET only), nothing reported
	post := site(t, false, map[string]http.HandlerFunc{"/graphql": gqlServer(true, true, graphiqlPage, true)})
	requireKeys(t, run(t, c, post.URL))

	// a docs page at /graphql and a soft-404 SPA: nothing
	docs := site(t, true, map[string]http.HandlerFunc{"/graphql": html(docsPage)})
	requireKeys(t, run(t, c, docs.URL))
	requireKeys(t, run(t, c, newCatchAll(t, graphiqlPage)))

	// two paths redirecting to one endpoint: reported once
	h := gqlServer(true, false, "", false)
	one := site(t, false, map[string]http.HandlerFunc{
		"/graphql": h,
		"/gql": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/graphql?"+r.URL.RawQuery, http.StatusMovedPermanently)
		},
	})
	if fs := run(t, c, one.URL); len(fs) != 1 {
		t.Errorf("one endpoint behind two paths: want 1 finding, got %v", keysOf(fs))
	}
}
