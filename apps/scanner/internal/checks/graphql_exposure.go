package checks

// graphql_exposure: GraphQL endpoints that tell anyone how they are built. Three
// misconfigurations, each read from the endpoint's own answer, never guessed:
//
//   - graphql_introspection_enabled: the endpoint answers an introspection query, so
//     anyone can download the whole schema (every type, field and argument, including
//     internal or unfinished ones).
//   - graphql_field_suggestions: introspection is off, but error messages still
//     suggest field names ("Did you mean ...?"), so the schema can be rebuilt word by
//     word. Not reported when introspection is on (the schema is already open).
//   - graphql_ide_exposed: the endpoint serves an in-browser GraphQL IDE (GraphiQL,
//     GraphQL Playground, Apollo Sandbox, Altair) to browsers, a development tool
//     wired to the live API.
//
// Only GETs of read-only queries (ADR-0008 §4 keeps POST in the active lane): first
// {__typename}, which every GraphQL server answers; an endpoint that does not answer
// it over GET (POST only, or Apollo Server's CSRF prevention) is outside this check.
// Introspection needs a JSON answer whose data.__schema.types lists the built-in
// __Schema type, which only a GraphQL engine executing the query produces; a page
// that quotes such an answer is not JSON from the endpoint. The IDE is recognised by
// its own script and stylesheet references or start-up call in the HTML the endpoint
// serves for Accept: text/html, read with an HTML tokenizer, so a documentation page
// that mentions or quotes an IDE as text never matches. Nothing is mutated, no
// variables or operations beyond these queries are sent.
//
// It owns graphql_introspection_enabled, which active_graphql reported before
// (check-ids.json "owner"): the exposure is a misconfiguration, readable without an
// active test.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	htmlx "golang.org/x/net/html"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// GraphQLExposure implements the graphql_exposure check.
type GraphQLExposure struct{}

// ID implements Check.
func (GraphQLExposure) ID() string { return evidence.CheckGraphqlExposure }

// graphqlExposurePaths: where GraphQL servers are usually mounted (graphql-js
// servers, Apollo, Yoga, WPGraphQL: /graphql; Hasura: /v1/graphql; gqlgen: /query).
// One request each when nothing answers there.
var graphqlExposurePaths = []string{"/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1", "/api/v1/graphql", "/gql", "/query"}

// The three read-only queries.
const (
	gqlTypenameQuery = "query{__typename}"
	gqlSchemaQuery   = "query{__schema{types{name}}}"
	// __Schema has "directives", not "directive": a server with suggestions on says
	// `Cannot query field "directive" on type "__Schema". Did you mean "directives"?`
	// (graphql-js, graphql-core and their ports), whether introspection is on or off.
	gqlSuggestQuery = "query{__schema{directive}}"
)

// gqlAnswer is the GraphQL response envelope (GraphQL over HTTP).
type gqlAnswer struct {
	Data   json.RawMessage `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

// gqlJSON parses a JSON GraphQL answer; false for anything else (HTML, a JSON
// array, a body without data or errors).
func gqlJSON(r *probe.Response) (gqlAnswer, bool) {
	var a gqlAnswer
	if r == nil || !isJSON(r) || json.Unmarshal(r.Body, &a) != nil {
		return a, false
	}
	return a, len(a.Data) > 0 || len(a.Errors) > 0
}

// typenameAnswered: data.__typename is a non-empty string (the root query type's
// name, "Query" or the server's own).
func typenameAnswered(r *probe.Response) (string, bool) {
	a, ok := gqlJSON(r)
	if !ok || r.StatusCode != 200 {
		return "", false
	}
	var d struct {
		Typename string `json:"__typename"`
	}
	if json.Unmarshal(a.Data, &d) != nil || strings.TrimSpace(d.Typename) == "" {
		return "", false
	}
	return d.Typename, true
}

// schemaAnswered: data.__schema.types lists named types, among them the built-in
// __Schema type every executed introspection query returns.
func schemaAnswered(r *probe.Response) (int, bool) {
	a, ok := gqlJSON(r)
	if !ok || r.StatusCode != 200 {
		return 0, false
	}
	var d struct {
		Schema struct {
			Types []struct {
				Name string `json:"name"`
			} `json:"types"`
		} `json:"__schema"`
	}
	if json.Unmarshal(a.Data, &d) != nil {
		return 0, false
	}
	builtin := false
	for _, t := range d.Schema.Types {
		if t.Name == "__Schema" {
			builtin = true
		}
	}
	return len(d.Schema.Types), builtin
}

var didYouMeanRe = regexp.MustCompile(`(?i)did you mean ["'\x60]?[_A-Za-z][_0-9A-Za-z]*`)

// suggestionAnswered: an error about our unknown field that suggests real names.
func suggestionAnswered(r *probe.Response) (string, bool) {
	a, ok := gqlJSON(r)
	if !ok {
		return "", false
	}
	for _, e := range a.Errors {
		if strings.Contains(e.Message, "directive") && didYouMeanRe.MatchString(e.Message) {
			return e.Message, true
		}
	}
	return "", false
}

// graphqlIDEs: each IDE's own asset names (script src / stylesheet href) and the
// start-up call its page makes. Matched against tags and inline scripts only.
var graphqlIDEs = []struct {
	product string
	assets  []string // substrings of a script src or link href, lower case
	calls   []string // substrings of an inline script
}{
	{"GraphiQL", []string{"graphiql.min.js", "graphiql.min.css", "graphiql.js", "graphiql.css", "/graphiql@", "/graphiql/"},
		[]string{"GraphiQL.createFetcher", "React.createElement(GraphiQL", "renderYogaGraphiQL"}},
	{"GraphQL Playground", []string{"graphql-playground-react", "graphql-playground"}, []string{"GraphQLPlayground.init("}},
	{"Apollo Sandbox", []string{"embeddable-sandbox.cdn.apollographql.com"}, []string{"EmbeddedSandbox("}},
	{"Altair", []string{"altair-static", "altair-graphql", "altair-express-middleware"}, []string{"AltairGraphQL.init("}},
}

// ideServed returns the IDE an HTML page loads, from its <script src>, <link href>
// and inline <script> bodies (text nodes, attributes of other tags and comments
// are never read).
func ideServed(r *probe.Response) (string, string, bool) {
	if r == nil || r.StatusCode != 200 || !strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "html") || !looksLikeHTML(r.Body) {
		return "", "", false
	}
	var refs []string
	var inline bytes.Buffer
	z := htmlx.NewTokenizer(bytes.NewReader(r.Body))
	inScript := false
	for {
		tt := z.Next()
		if tt == htmlx.ErrorToken {
			break
		}
		switch tt {
		case htmlx.StartTagToken, htmlx.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			tag := string(name)
			inScript = tag == "script" && tt == htmlx.StartTagToken
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				if (tag == "script" && string(k) == "src") || (tag == "link" && string(k) == "href") {
					refs = append(refs, strings.ToLower(string(v)))
				}
			}
		case htmlx.EndTagToken:
			inScript = false
		case htmlx.TextToken:
			if inScript {
				inline.Write(z.Text())
			}
		}
	}
	for _, ide := range graphqlIDEs {
		for _, ref := range refs {
			for _, a := range ide.assets {
				if strings.Contains(ref, a) {
					return ide.product, "loads " + evidence.Truncate(ref, 120), true
				}
			}
		}
		for _, c := range ide.calls {
			if bytes.Contains(inline.Bytes(), []byte(c)) {
				return ide.product, "inline script calls " + c, true
			}
		}
	}
	return "", "", false
}

// Run implements Check.
func (c GraphQLExposure) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	f := newFetcher(t)
	var out []evidence.Finding
	seen := map[string]bool{} // final endpoint URLs already examined (two paths, one endpoint)
	for _, path := range graphqlExposurePaths {
		live, err := f.getURL(ctx, gqlURL(t, path, gqlTypenameQuery))
		if err != nil {
			return out, err
		}
		root, ok := typenameAnswered(live)
		if !ok {
			continue
		}
		endpoint := live.URL.Scheme + "://" + live.URL.Host + live.URL.Path
		if seen[endpoint] {
			continue
		}
		seen[endpoint] = true
		params := map[string]string{"path": path}

		schema, err := f.getURL(ctx, gqlURL(t, path, gqlSchemaQuery))
		if err != nil {
			return out, err
		}
		if n, ok := schemaAnswered(schema); ok {
			out = append(out, evidence.New(c.ID(), "graphql_introspection_enabled", params, evidence.KindHttpResponse, t.URL(path),
				fmt.Sprintf("GET %s?query=%s -> HTTP %d, JSON data.__schema.types lists %d types including the built-in __Schema: "+
					"the endpoint executes introspection queries from anyone (GET %s?query=%s first answered data.__typename = %q). Read-only queries; nothing else was sent",
					path, gqlSchemaQuery, schema.StatusCode, n, path, gqlTypenameQuery, evidence.Truncate(root, 60))))
		} else {
			sugg, err := f.getURL(ctx, gqlURL(t, path, gqlSuggestQuery))
			if err != nil {
				return out, err
			}
			if msg, ok := suggestionAnswered(sugg); ok {
				out = append(out, evidence.New(c.ID(), "graphql_field_suggestions", params, evidence.KindHttpResponse, t.URL(path),
					fmt.Sprintf("GET %s?query=%s -> HTTP %d, error: %q. Introspection is refused, but error messages still suggest field names. Read-only queries; nothing else was sent",
						path, gqlSuggestQuery, sugg.StatusCode, evidence.Truncate(msg, 200))))
			}
		}

		page, err := f.answer(ctx, func() (*probe.Response, error) { return t.Probe.GetAccept(ctx, t.URL(path), "text/html") })
		if err != nil {
			return out, err
		}
		if product, sig, ok := ideServed(page); ok {
			ideParams := map[string]string{"path": path, "product": product}
			out = append(out, evidence.New(c.ID(), "graphql_ide_exposed", ideParams, evidence.KindHttpResponse, t.URL(path),
				fmt.Sprintf("GET %s (Accept: text/html) -> HTTP %d, %s page: %s. The endpoint answers GraphQL queries (GET %s?query=%s -> data.__typename = %q)",
					path, page.StatusCode, product, sig, path, gqlTypenameQuery, evidence.Truncate(root, 60))))
		}
	}
	return out, f.done()
}

// gqlURL is path on the target with ?query=q.
func gqlURL(t Target, path, q string) string {
	return t.URL(path) + "?query=" + url.QueryEscape(q)
}
