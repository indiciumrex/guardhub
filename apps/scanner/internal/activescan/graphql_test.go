package activescan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
)

// gqlSchema: productByName(name: String!) -> Product (an object), lookup(code:
// String!) -> String, product(id: Int!) (not a String/ID argument), and
// search(term: String, limit: Int!) (another required argument: not callable
// with term alone).
const gqlSchema = `{"data":{"__schema":{"queryType":{"name":"Query","fields":[
 {"name":"productByName","args":[{"name":"name","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"String"}}}],"type":{"kind":"OBJECT","ofType":null}},
 {"name":"lookup","args":[{"name":"code","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"String"}}}],"type":{"kind":"SCALAR","ofType":null}},
 {"name":"product","args":[{"name":"id","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"Int"}}}],"type":{"kind":"OBJECT","ofType":null}},
 {"name":"search","args":[{"name":"term","type":{"kind":"SCALAR","name":"String","ofType":null}},{"name":"limit","type":{"kind":"NON_NULL","name":null,"ofType":{"kind":"SCALAR","name":"Int"}}}],"type":{"kind":"LIST","ofType":{"kind":"OBJECT"}}}
]}}}}`

// gqlLab: /graphql (GET) and /gql (POST only) run productByName through
// concatenated SQL (an odd number of quotes breaks it, as SQLite says) and
// lookup through a validator that refuses any quote with a database-looking
// message (the doubled quote too: the control rule's case); /v1/graphql is the
// same schema with parameterised SQL; /api/graphql has introspection off.
// Test scaffolding.
func gqlLab(t *testing.T, log *[]string) *httptest.Server {
	t.Helper()
	jsonW := func(w http.ResponseWriter, status int, body string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
	engine := func(vulnerable, postOnly bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Cookie") != "" {
				t.Errorf("a GraphQL request carried a session")
			}
			if postOnly && r.Method != http.MethodPost {
				jsonW(w, 405, `{"errors":[{"message":"GraphQL only accepts POST requests."}]}`)
				return
			}
			var in struct {
				Query     string            `json:"query"`
				Variables map[string]string `json:"variables"`
			}
			if r.Method == http.MethodPost {
				b, _ := io.ReadAll(r.Body)
				if json.Unmarshal(b, &in) != nil || r.Header.Get("Content-Type") != "application/json" {
					t.Errorf("POST body %q", b)
				}
			} else {
				in.Query = r.URL.Query().Get("query")
				_ = json.Unmarshal([]byte(r.URL.Query().Get("variables")), &in.Variables)
			}
			*log = append(*log, r.Method+" "+r.URL.Path+" "+in.Query+" "+in.Variables["v"])
			if l := strings.ToLower(in.Query); strings.Contains(l, "mutation") || strings.Contains(l, "subscription") ||
				(!strings.HasPrefix(in.Query, "{") && !strings.HasPrefix(in.Query, "query(")) {
				t.Errorf("not a read-only query: %q", in.Query)
			}
			v := in.Variables["v"]
			switch {
			case strings.HasPrefix(in.Query, "{__schema"):
				jsonW(w, 200, gqlSchema)
			case strings.Contains(in.Query, "lookup("):
				if strings.Contains(v, "'") {
					jsonW(w, 200, `{"data":{"lookup":null},"errors":[{"message":"unrecognized token: quotes are not allowed in a code"}]}`)
					return
				}
				jsonW(w, 200, `{"data":{"lookup":null}}`)
			case strings.Contains(in.Query, "productByName("):
				if vulnerable && strings.Count(v, "'")%2 == 1 {
					jsonW(w, 200, `{"data":{"productByName":null},"errors":[{"message":"unrecognized token: \"'`+v+`'\""}]}`)
					return
				}
				jsonW(w, 200, `{"data":{"productByName":null}}`)
			default:
				t.Errorf("unexpected query %q", in.Query)
				jsonW(w, 400, `{"errors":[{"message":"?"}]}`)
			}
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/search?q=a">s</a></body></html>`))
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>none</body></html>`))
	})
	mux.HandleFunc("/graphql", engine(true, false))
	mux.HandleFunc("/gql", engine(true, true))
	mux.HandleFunc("/v1/graphql", engine(false, false))
	mux.HandleFunc("/api/graphql", func(w http.ResponseWriter, _ *http.Request) {
		jsonW(w, 400, `{"errors":[{"message":"GraphQL introspection is not allowed"}]}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestGraphQLInjection(t *testing.T) {
	var seen []string
	env := newEnv(t, gqlLab(t, &seen))
	fs, err := GraphQL{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fs {
		if f.FindingKey != "graphql_sqli" {
			t.Errorf("key %s", f.FindingKey)
		}
		got = append(got, f.Params["method"]+" "+f.Params["path"]+" "+f.Params["field"]+"."+f.Params["arg"])
	}
	sort.Strings(got)
	// lookup (refuses the doubled quote too), /v1/graphql (parameterised) and
	// /api/graphql (introspection off: outside) are not reported
	if strings.Join(got, ",") != "GET /graphql productByName.name,POST /gql productByName.name" {
		t.Errorf("reported %v", got)
	}
	posts := 0
	for _, s := range seen {
		if strings.HasPrefix(s, "POST ") {
			posts++
			if !strings.HasPrefix(s, "POST /gql ") {
				t.Errorf("a POST to an endpoint that takes GET: %q", s)
			}
		}
	}
	// /gql: the schema, then base/quote/ctl for lookup and for productByName
	if posts != 7 {
		t.Errorf("POSTs = %d, want 7: %v", posts, seen)
	}
}

func TestStringArgsReadsQueryFields(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	args := stringArgs(&active.Response{Status: 200, Header: h, Body: []byte(gqlSchema)})
	var got []string
	for _, a := range args {
		got = append(got, a.field+"."+a.arg+":"+a.varType)
		if (a.field == "lookup") != a.leaf {
			t.Errorf("%s: leaf %v", a.field, a.leaf)
		}
	}
	if strings.Join(got, ",") != "lookup.code:String!,productByName.name:String!" {
		t.Errorf("args %v", got)
	}
	// A nullable ID argument of a field answering a non-null list of objects
	// (productsByCategory(category: ID): [Product!]!): varType ID, not a leaf.
	listSchema := `{"data":{"__schema":{"queryType":{"name":"Query","fields":[
 {"name":"productsByCategory","args":[{"name":"category","type":{"kind":"SCALAR","name":"ID","ofType":null}}],"type":{"kind":"NON_NULL","ofType":{"kind":"LIST","ofType":{"kind":"NON_NULL","ofType":{"kind":"OBJECT"}}}}}
]}}}}`
	list := stringArgs(&active.Response{Status: 200, Header: h, Body: []byte(listSchema)})
	if len(list) != 1 || list[0].field+"."+list[0].arg+":"+list[0].varType != "productsByCategory.category:ID" || list[0].leaf {
		t.Errorf("list args %+v", list)
	}
	for name, r := range map[string]*active.Response{
		"html":  {Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(gqlSchema)},
		"error": {Status: 400, Header: h, Body: []byte(gqlSchema)},
		"null":  {Status: 200, Header: h, Body: []byte(`{"data":{"__schema":null}}`)},
		"nil":   nil,
	} {
		if len(stringArgs(r)) != 0 {
			t.Errorf("%s: arguments read", name)
		}
	}
}
