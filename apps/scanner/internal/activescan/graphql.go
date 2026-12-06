package activescan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

// ---- GraphQL introspection ----

// GraphQL: a GraphQL endpoint that answers an introspection query from anyone,
// handing out its whole schema (every type, field and argument, including
// internal or unfinished ones). One GET per candidate endpoint with the
// smallest introspection query, {__schema{queryType{name}}}; a finding needs
// a JSON answer whose data.__schema.queryType.name is a non-empty string, which
// only a GraphQL engine executing the query produces (a page that merely
// mentions __schema, an error, or an HTML playground is not one). Read-only:
// a query, never a mutation. Endpoints that accept queries only by POST are
// outside the check (GET only, ADR-0008 §4).
type GraphQL struct{}

// ID implements Check.
func (GraphQL) ID() string { return evidence.CheckActiveGraphql }

// graphqlPaths: the paths GraphQL servers are usually mounted at. Discovery
// adds any same-origin page or point whose path names graphql or gql.
var graphqlPaths = []string{"/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1", "/gql"}

// graphqlMaxEndpoints bounds the requests: one per candidate.
const graphqlMaxEndpoints = 8

// Run implements Check.
func (c GraphQL) Run(ctx context.Context, env Env) ([]evidence.Finding, error) {
	if env.Origin == nil {
		return nil, nil
	}
	var out []evidence.Finding
	p := payload("graphql.introspect")
	for _, path := range graphqlCandidates(env) {
		u := &url.URL{Scheme: env.Origin.Scheme, Host: env.Origin.Host, Path: path}
		r, err := env.send(ctx, active.Probe(c.ID(), u, "query", p))
		if err != nil {
			return out, err
		}
		name, ok := introspected(r)
		if !ok {
			continue
		}
		out = append(out, evidence.New(c.ID(), "graphql_introspection_enabled",
			map[string]string{"path": path},
			evidence.KindHttpResponse, u.Scheme+"://"+u.Host+path,
			fmt.Sprintf("GET %s?query=%s -> HTTP %d, JSON data.__schema.queryType.name = %q: the endpoint executes introspection queries from anyone. A read-only query; nothing else was sent",
				path, p.Value, r.Status, evidence.Truncate(name, 60))))
	}
	return out, nil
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

// introspected: r is a JSON answer with data.__schema.queryType.name set.
func introspected(r *active.Response) (string, bool) {
	if r == nil || r.Status != 200 || r.Location != "" {
		return "", false
	}
	if ct := strings.ToLower(r.Header.Get("Content-Type")); !strings.Contains(ct, "json") {
		return "", false
	}
	var doc struct {
		Data *struct {
			Schema *struct {
				QueryType *struct {
					Name string `json:"name"`
				} `json:"queryType"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if json.Unmarshal(r.Body, &doc) != nil || doc.Data == nil || doc.Data.Schema == nil || doc.Data.Schema.QueryType == nil {
		return "", false
	}
	name := strings.TrimSpace(doc.Data.Schema.QueryType.Name)
	return name, name != ""
}
