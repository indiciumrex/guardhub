package activescan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

// ---- GraphQL injection ----

// GraphQL: SQL injection through an argument of a GraphQL query (graphql_sqli).
// For each candidate endpoint the check asks the catalogue's introspection query
// for the query root's fields (GET; by JSON POST only where GET answered 405, the
// GraphQL lane of ADR-0008 §4). For up to graphqlMaxArgs String/ID arguments of
// query fields (never a mutation or subscription: the lane builds query
// documents only) it sends the plain word, the word with one quote and the word
// with the quote doubled as that argument's variable. A finding needs the quote
// answer to carry a database error the plain word and the doubled quote do not:
// the doubled quote is the same input made valid SQL, so a difference it also
// causes (a validator that refuses any quote, an echo) is no finding.
//
// Introspection itself is the passive graphql_exposure check's finding
// (check-ids.json owner); an endpoint with introspection off is outside this
// check: without the schema it does not know the arguments.
type GraphQL struct{}

// ID implements Check.
func (GraphQL) ID() string { return evidence.CheckActiveGraphql }

// graphqlPaths: the paths GraphQL servers are usually mounted at. Discovery
// adds any same-origin page or point whose path names graphql or gql.
var graphqlPaths = []string{"/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1", "/gql"}

const (
	graphqlMaxEndpoints = 8 // candidate endpoints asked for their schema
	graphqlMaxArgs      = 4 // String/ID arguments tested per endpoint (3 requests each at most)
)

// Run implements Check.
func (c GraphQL) Run(ctx context.Context, env Env) ([]evidence.Finding, error) {
	if env.Origin == nil {
		return nil, nil
	}
	var out []evidence.Finding
	schemaQ := payload("graphql.schema")
	for _, path := range graphqlCandidates(env) {
		ep := &url.URL{Scheme: env.Origin.Scheme, Host: env.Origin.Host, Path: path}
		post := false
		req, err := active.GraphQLSchema(c.ID(), ep, schemaQ, false)
		if err != nil {
			return out, err
		}
		r, err := send(ctx, env.Client, req) // anonymous: the GraphQL lane never carries a session
		if err != nil {
			return out, err
		}
		if r != nil && r.Status == http.StatusMethodNotAllowed { // GET refused: the narrow POST lane
			post = true
			if req, err = active.GraphQLSchema(c.ID(), ep, schemaQ, true); err != nil {
				return out, err
			}
			if r, err = send(ctx, env.Client, req); err != nil {
				return out, err
			}
		}
		for _, a := range stringArgs(r) {
			f, err := c.probe(ctx, env, ep, a, post)
			if err != nil {
				return out, err
			}
			if f != nil {
				out = append(out, *f)
			}
		}
	}
	return out, nil
}

// gqlArg is one String/ID argument of a query field.
type gqlArg struct {
	field, arg, varType string
	leaf                bool // the field returns a scalar or enum: no selection set
}

func (c GraphQL) probe(ctx context.Context, env Env, ep *url.URL, a gqlArg, post bool) (*evidence.Finding, error) {
	ask := func(id string) (*active.Response, error) {
		req, err := active.GraphQLArgProbe(c.ID(), ep, a.field, a.arg, a.varType, a.leaf, payload(id), post)
		if err != nil {
			return nil, err
		}
		return send(ctx, env.Client, req)
	}
	base, err := ask("graphql.sqli.base")
	if err != nil || base == nil || sqlErrorRe.MatchString(gqlText(base)) {
		return nil, err
	}
	q, err := ask("graphql.sqli.quote")
	if err != nil || q == nil {
		return nil, err
	}
	m := sqlErrorRe.FindString(gqlText(q))
	if m == "" {
		return nil, nil
	}
	ctl, err := ask("graphql.sqli.ctl")
	if err != nil || ctl == nil {
		return nil, err
	}
	if sqlErrorRe.MatchString(gqlText(ctl)) || ctl.Status != base.Status {
		return nil, nil
	}
	method := "GET"
	if post {
		method = "POST"
	}
	f := evidence.New(c.ID(), "graphql_sqli",
		map[string]string{"path": ep.Path, "field": a.field, "arg": a.arg, "method": method},
		evidence.KindHttpResponse, ep.Scheme+"://"+ep.Host+ep.Path+"?"+a.field+"."+a.arg,
		fmt.Sprintf("%s %s: query %s(%s: <a word with one quote>) -> HTTP %d with a database error (%q); the same word with the quote doubled -> HTTP %d without it, like the plain word. Read-only queries only; no mutation was sent",
			method, ep.Path, a.field, a.arg, q.Status, evidence.Truncate(m, 80), ctl.Status))
	return &f, nil
}

// gqlText is what a GraphQL answer says: the decoded error messages of a JSON
// answer (a database error quoted inside JSON has its quotes escaped), or the
// raw body when it is not JSON.
func gqlText(r *active.Response) string {
	var doc struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal(r.Body, &doc) != nil {
		return string(r.Body)
	}
	var b strings.Builder
	for _, e := range doc.Errors {
		b.WriteString(e.Message)
		b.WriteByte('\n')
	}
	return b.String()
}

// stringArgs reads the introspection answer: the String/ID arguments of query
// fields whose other arguments are all optional (so the query is valid with
// that one argument), sorted, at most graphqlMaxArgs.
func stringArgs(r *active.Response) []gqlArg {
	if r == nil || r.Status != http.StatusOK || r.Location != "" ||
		!strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "json") {
		return nil
	}
	type typeRef struct {
		Kind   string   `json:"kind"`
		Name   string   `json:"name"`
		OfType *typeRef `json:"ofType"`
	}
	var doc struct {
		Data *struct {
			Schema *struct {
				QueryType *struct {
					Fields []struct {
						Name string `json:"name"`
						Args []struct {
							Name string  `json:"name"`
							Type typeRef `json:"type"`
						} `json:"args"`
						Type typeRef `json:"type"`
					} `json:"fields"`
				} `json:"queryType"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if json.Unmarshal(r.Body, &doc) != nil || doc.Data == nil || doc.Data.Schema == nil || doc.Data.Schema.QueryType == nil {
		return nil
	}
	named := func(t typeRef) (string, bool) { // String/ID, optionally non-null
		if t.Kind == "NON_NULL" && t.OfType != nil && t.OfType.Kind == "SCALAR" {
			return t.OfType.Name + "!", true
		}
		return t.Name, t.Kind == "SCALAR"
	}
	leaf := func(t typeRef) bool {
		for t.OfType != nil && (t.Kind == "NON_NULL" || t.Kind == "LIST") {
			t = *t.OfType
		}
		return t.Kind == "SCALAR" || t.Kind == "ENUM"
	}
	var out []gqlArg
	for _, f := range doc.Data.Schema.QueryType.Fields {
		if strings.HasPrefix(f.Name, "__") {
			continue
		}
		for i, a := range f.Args {
			vt, ok := named(a.Type)
			if !ok || (vt != "String" && vt != "String!" && vt != "ID" && vt != "ID!") {
				continue
			}
			others := true
			for j, o := range f.Args {
				if j != i && o.Type.Kind == "NON_NULL" {
					others = false
				}
			}
			if others {
				out = append(out, gqlArg{field: f.Name, arg: a.Name, varType: vt, leaf: leaf(f.Type)})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].field+"."+out[i].arg < out[j].field+"."+out[j].arg
	})
	if len(out) > graphqlMaxArgs {
		out = out[:graphqlMaxArgs]
	}
	return out
}

// graphqlCandidates: the usual mount paths, then discovered same-origin paths
// naming graphql/gql, deduplicated, at most graphqlMaxEndpoints.
func graphqlCandidates(env Env) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p == "" || seen[p] || len(out) >= graphqlMaxEndpoints {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, p := range graphqlPaths {
		add(p)
	}
	var found []string
	note := func(u *url.URL) {
		if u == nil || !strings.EqualFold(u.Host, env.Origin.Host) {
			return
		}
		l := strings.ToLower(u.Path)
		if strings.Contains(l, "graphql") || strings.HasSuffix(l, "/gql") {
			found = append(found, u.Path)
		}
	}
	for _, pg := range env.Pages {
		note(pg.URL)
	}
	for _, pt := range env.Points {
		note(pt.URL)
	}
	sort.Strings(found)
	for _, p := range found {
		add(p)
	}
	return out
}
