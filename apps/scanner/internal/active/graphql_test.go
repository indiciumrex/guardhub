package active

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// The GraphQL lane builds only read-only queries: every document starts with
// `query(` or the `{` shorthand, field and argument must be GraphQL names, the
// variable type is String/ID, and the catalogue value never enters the text.
func TestGraphQLLaneBuildsQueriesOnly(t *testing.T) {
	ep, _ := url.Parse("http://t.test/graphql?x=1#f")
	quote, _ := PayloadByID("graphql.sqli.quote")
	schema, _ := PayloadByID("graphql.schema")
	const mod = "active_graphql"

	r, err := GraphQLArgProbe(mod, ep, "productByName", "name", "String!", false, quote, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := r.gql.doc, `query($v:String!){productByName(name:$v){__typename}}`; got != want {
		t.Errorf("doc %q, want %q", got, want)
	}
	if strings.Contains(r.gql.doc, quote.Value) {
		t.Error("the catalogue value is in the query text")
	}
	u := r.url()
	if u.Query().Get("x") != "" || u.Fragment != "" || u.Query().Get("variables") != `{"v":"gh7q'"}` {
		t.Errorf("GET url %s", u)
	}
	leaf, _ := GraphQLArgProbe(mod, ep, "lookup", "code", "ID", true, quote, true)
	if leaf.gql.doc != `query($v:ID){lookup(code:$v)}` || leaf.url().RawQuery != "" {
		t.Errorf("leaf/POST: doc %q url %s", leaf.gql.doc, leaf.url())
	}
	var body map[string]any
	if json.Unmarshal([]byte(leaf.gql.body()), &body) != nil || body["query"] != leaf.gql.doc {
		t.Errorf("POST body %s", leaf.gql.body())
	}

	for name, c := range map[string]struct{ field, arg, typ string }{
		"mutation in a name":   {"x}mutation{drop", "name", "String"},
		"space":                {"a b", "name", "String"},
		"brace in arg":         {"product", "id){a", "String"},
		"empty":                {"", "name", "String"},
		"leading digit":        {"1x", "name", "String"},
		"object variable type": {"product", "where", "ProductFilter"},
		"list variable type":   {"product", "ids", "[ID]"},
		"int variable":         {"product", "id", "Int!"},
	} {
		if _, err := GraphQLArgProbe(mod, ep, c.field, c.arg, c.typ, true, quote, false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := GraphQLArgProbe(mod, ep, "a", "b", "String", true, schema, false); err == nil {
		t.Error("a document payload accepted as a variable value")
	}
	if _, err := GraphQLSchema(mod, ep, quote, false); err == nil {
		t.Error("a variable value accepted as a document")
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("another module's payload accepted")
			}
		}()
		other, _ := PayloadByID("sqli.quote")
		_, _ = GraphQLArgProbe(mod, ep, "a", "b", "String", true, other, false)
	}()
}

// The client sends a GraphQL POST as JSON, never follows its redirect, caps
// POSTs per endpoint, refuses a GraphQL request that carries a session, and
// logs field.arg, never the value.
func TestGraphQLLaneClient(t *testing.T) {
	var posts int
	var lastBody, lastCT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts++
			b, _ := io.ReadAll(r.Body)
			lastBody, lastCT = string(b), r.Header.Get("Content-Type")
		}
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/graphql", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":null}`))
	}))
	defer srv.Close()
	c, log := newTestClient(t, srv, &StaticKill{}, Limits{})
	ctx := context.Background()
	const mod = "active_graphql"
	quote, _ := PayloadByID("graphql.sqli.quote")
	ep, _ := url.Parse(srv.URL + "/graphql")

	r, _ := GraphQLArgProbe(mod, ep, "productByName", "name", "String!", false, quote, true)
	if _, err := c.Send(ctx, r); err != nil {
		t.Fatal(err)
	}
	if lastCT != "application/json" || lastBody != `{"query":"query($v:String!){productByName(name:$v){__typename}}","variables":{"v":"gh7q'"}}` {
		t.Errorf("POST %s %s", lastCT, lastBody)
	}
	moved, _ := url.Parse(srv.URL + "/moved")
	mr, _ := GraphQLArgProbe(mod, moved, "a", "b", "String", true, quote, false)
	resp, err := c.Send(ctx, mr)
	if err != nil || resp.Location == "" {
		t.Errorf("a GraphQL redirect was followed: %v %+v", err, resp)
	}
	if _, err := c.Send(ctx, AsSession(r, &Session{Name: "a", Cookie: "s=1"})); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("a GraphQL request with a session was not refused: %v", err)
	}
	for i := 1; i < maxGraphQLPostsPerEndpoint; i++ {
		if _, err := c.Send(ctx, r); err != nil {
			t.Fatalf("POST %d refused: %v", i+1, err)
		}
	}
	if _, err := c.Send(ctx, r); !errors.Is(err, ErrFormBudget) {
		t.Fatalf("POST %d was not refused: %v", maxGraphQLPostsPerEndpoint+1, err)
	}
	if posts != maxGraphQLPostsPerEndpoint {
		t.Errorf("POSTs that reached the server = %d", posts)
	}
	for _, e := range log.Entries() {
		if strings.Contains(e.Param+e.Path+e.PayloadID, "gh7q") {
			t.Errorf("a value reached the log: %+v", e)
		}
		if e.Outcome == OutcomeSent && e.Param != "productByName.name" && e.Param != "a.b" {
			t.Errorf("logged param %q", e.Param)
		}
	}
}
