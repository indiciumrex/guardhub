package active

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
)

// The GraphQL lane (ADR-0008 §4 GraphQL amendment, §5). It exists only for the
// active_graphql check and is as narrow as the form lane: a module cannot send
// arbitrary GraphQL. A request is either
//
//   - GraphQLSchema: the catalogue's one introspection query (InGraphQL), or
//   - GraphQLArgProbe: a read-only query the package builds itself from a fixed
//     template, `query($v:T){field(arg:$v)}` (plus `{__typename}` when the field
//     returns an object), where field and arg are GraphQL Names (validated), T is
//     String, String!, ID or ID!, and the catalogue value (InGraphQLVar) travels
//     in the variables, never in the query text.
//
// The operation keyword is always `query` (or the shorthand `{`): no request of
// this lane can be a mutation or a subscription, whatever names a schema holds.
// A request goes by GET (query and variables in the query string) or, only for
// an endpoint that refused GET with 405, by POST with a JSON body. Per endpoint,
// at most maxGraphQLPostsPerEndpoint POSTs (client-enforced). A GraphQL request
// is never redirected and never carries a session: every request is anonymous.

// graphQLName is the GraphQL Name production (spec §2.1.9).
var graphQLName = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]{0,63}$`)

// graphQLVarTypes are the only variable types the lane declares.
var graphQLVarTypes = map[string]bool{"String": true, "String!": true, "ID": true, "ID!": true}

// maxGraphQLPostsPerEndpoint caps the POSTs to one endpoint path in a scan.
const maxGraphQLPostsPerEndpoint = 16

// gqlSpec is the assembled, immutable plan for one GraphQL request.
type gqlSpec struct {
	doc      string // the query document (catalogue text or the fixed template)
	varValue string // the one variable's value ("" with hasVar false)
	hasVar   bool
	post     bool   // JSON POST (only after GET answered 405)
	logParam string // what the request log records about it: field.arg or "schema"
}

// GraphQLSchema is the catalogue introspection query to endpoint, by GET or
// (post) by JSON POST.
func GraphQLSchema(module string, endpoint *url.URL, p Payload, post bool) (Request, error) {
	if module == "" || endpoint == nil {
		return Request{}, errors.New("active: a GraphQL request needs a module and an endpoint")
	}
	mustCatalogued(module, p)
	if p.In != InGraphQL {
		return Request{}, errors.New("active: a GraphQL document must be an InGraphQL payload")
	}
	return Request{module: module, payload: p, target: bare(endpoint),
		gql: &gqlSpec{doc: p.Value, post: post, logParam: "schema"}}, nil
}

// GraphQLArgProbe puts catalogue value p into argument arg of query field field
// (declared as varType), by GET or (post) JSON POST. leaf: the field returns a
// scalar or enum (no selection set); otherwise `{__typename}` is selected.
func GraphQLArgProbe(module string, endpoint *url.URL, field, arg, varType string, leaf bool, p Payload, post bool) (Request, error) {
	if module == "" || endpoint == nil {
		return Request{}, errors.New("active: a GraphQL request needs a module and an endpoint")
	}
	if !graphQLName.MatchString(field) || !graphQLName.MatchString(arg) {
		return Request{}, errors.New("active: GraphQL field and argument must be GraphQL names")
	}
	if !graphQLVarTypes[varType] {
		return Request{}, errors.New("active: a GraphQL probe variable is String or ID only")
	}
	mustCatalogued(module, p)
	if p.In != InGraphQLVar {
		return Request{}, errors.New("active: a GraphQL argument value must be an InGraphQLVar payload")
	}
	return Request{module: module, payload: p, target: bare(endpoint),
		gql: &gqlSpec{doc: argProbeDoc(field, arg, varType, leaf), varValue: p.Value, hasVar: true, post: post,
			logParam: field + "." + arg}}, nil
}

// argProbeDoc is the fixed template. Names are validated by the caller.
func argProbeDoc(field, arg, varType string, leaf bool) string {
	sel := "{__typename}"
	if leaf {
		sel = ""
	}
	return "query($v:" + varType + "){" + field + "(" + arg + ":$v)" + sel + "}"
}

// bare is endpoint without query or fragment: the lane owns the query string.
func bare(u *url.URL) *url.URL {
	c := *u
	c.RawQuery, c.Fragment = "", ""
	return &c
}

// variables is the JSON variables object ("" without a variable).
func (s *gqlSpec) variables() string {
	if !s.hasVar {
		return ""
	}
	b, _ := json.Marshal(map[string]string{"v": s.varValue})
	return string(b)
}

// getURL is the GET form: ?query=...&variables=...
func (s *gqlSpec) getURL(endpoint *url.URL) *url.URL {
	u := *endpoint
	q := url.Values{}
	q.Set("query", s.doc)
	if v := s.variables(); v != "" {
		q.Set("variables", v)
	}
	u.RawQuery = q.Encode()
	return &u
}

// body is the JSON POST body.
func (s *gqlSpec) body() string {
	m := map[string]any{"query": s.doc}
	if s.hasVar {
		m["variables"] = map[string]string{"v": s.varValue}
	}
	b, _ := json.Marshal(m)
	return string(b)
}
