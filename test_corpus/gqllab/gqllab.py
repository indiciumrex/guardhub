"""GraphQL lab targets for active_graphql (ADR-0008 §9). Lab network only.

A real GraphQL engine (graphql-core, the reference implementation's Python port, pinned in the
Dockerfile) behind a stdlib HTTP server. Each endpoint's introspection setting is lab design
data, written here and nowhere else:

  av-gql         /graphql and /v1/graphql: introspection ON, GET and POST       (VULN)
                 /api/graphql: introspection OFF (NoSchemaIntrospectionCustomRule), real
                 queries still work                                              (safe)
  av-gql2        /api/graphql: introspection ON, GET and POST                    (VULN)
                 /graphql: introspection ON but POST only (GET -> 405)           (VULN, outside:
                 the check sends GET only)
                 /gql: an HTML documentation page that quotes an introspection answer (safe)
  av-gql-closed  every usual path: introspection OFF, real queries work          (safe)

The manifests (test_corpus/active/manifests/av-gql*.yaml) list exactly the VULN lines; the
independent client test_corpus/oracles/graphql/oracle_gql.py confirms each endpoint's setting by
POSTing the full standard introspection query.

Passive graphql_exposure targets (Gate L), behind the hardened nginx sites of nginx/gx.conf, which
pass only the paths below to this server (Host kept):

  gx-gqlopen     /graphql: introspection ON, GraphiQL for Accept: text/html      (VULN x2)
  gx-playground  /v1/graphql: introspection ON, GraphQL Playground page;
                 /api/graphql: introspection ON, no IDE                          (VULN x3)
  gx-suggest     /api/graphql: introspection OFF, suggestions ON (graphql-core's
                 own "Did you mean"), no IDE                                     (VULN)
  gx-suggest2    /graphql: introspection OFF, suggestions ON, Apollo Sandbox page (VULN x2)
  gx-masked      /graphql: introspection OFF, suggestions MASKED, no IDE         (safe)
  gx-postonly    /graphql: introspection ON but POST only (GET -> 405)           (VULN, outside:
                 graphql_exposure sends GET only)
  gx-docs        /graphql: an HTML documentation page (nginx), no GraphQL        (safe)

test_corpus/manifests/gx-*.yaml list exactly the VULN lines; the independent client
test_corpus/oracles/graphql/oracle_gql_passive.py confirms each by its own method.

    python3 gqllab.py [PORT]
"""

from __future__ import annotations

import html
import json
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from graphql import build_schema, execute, parse, specified_rules, validate
from graphql.error import GraphQLError
from graphql.validation import NoSchemaIntrospectionCustomRule

SCHEMA = build_schema("""
type Product { id: Int!, name: String!, price: Float! }
type Query { product(id: Int!): Product, products: [Product!]! }
""")
PRODUCTS = [{"id": 1, "name": "apple", "price": 1.5}, {"id": 2, "name": "pear", "price": 2.0}]
ROOT = {"product": lambda _info, id: next((p for p in PRODUCTS if p["id"] == id), None), "products": lambda _info: PRODUCTS}

OPEN, CLOSED, POST_ONLY = "open", "closed", "post-only"
MASKED = "closed-masked"  # introspection off AND "Did you mean" removed from error messages
ENDPOINTS = {
    "av-gql": {"/graphql": OPEN, "/v1/graphql": OPEN, "/api/graphql": CLOSED},  # VULN: /graphql, /v1/graphql
    "av-gql2": {"/api/graphql": OPEN, "/graphql": POST_ONLY},  # VULN: /api/graphql; /graphql (outside: POST only)
    "av-gql-closed": {p: CLOSED for p in ("/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1", "/gql")},
    # passive graphql_exposure targets (nginx/gx.conf in front)
    "gx-gqlopen": {"/graphql": OPEN},
    "gx-playground": {"/v1/graphql": OPEN, "/api/graphql": OPEN},
    "gx-suggest": {"/api/graphql": CLOSED},
    "gx-suggest2": {"/graphql": CLOSED},
    "gx-masked": {"/graphql": MASKED},
    "gx-postonly": {"/graphql": POST_ONLY},
}
# The in-browser IDE an endpoint serves to Accept: text/html (GET without a query), as the
# products' own middleware does (express-graphql/graphql-http GraphiQL, graphql-playground-html,
# Apollo Server's embedded Sandbox). Their assets point at the CDNs: nothing loads them in the lab.
GRAPHIQL = ("<!doctype html><html lang=en><head><title>GraphiQL</title>"
            '<link rel="stylesheet" href="https://unpkg.com/graphiql@3.7.1/graphiql.min.css" /></head>'
            '<body style="margin:0"><div id="graphiql" style="height:100vh">Loading...</div>'
            '<script crossorigin src="https://unpkg.com/react@18/umd/react.production.min.js"></script>'
            '<script crossorigin src="https://unpkg.com/react-dom@18/umd/react-dom.production.min.js"></script>'
            '<script src="https://unpkg.com/graphiql@3.7.1/graphiql.min.js" type="application/javascript"></script>'
            "<script>const fetcher = GraphiQL.createFetcher({ url: location.pathname });"
            "ReactDOM.createRoot(document.getElementById('graphiql')).render(React.createElement(GraphiQL, { fetcher }));"
            "</script></body></html>")  # fmt: skip
PLAYGROUND = ("<!DOCTYPE html><html><head><meta charset=utf-8/><title>GraphQL Playground</title>"
              '<link rel="stylesheet" href="//cdn.jsdelivr.net/npm/graphql-playground-react@1.7.42/build/static/css/index.css" />'
              '<script src="//cdn.jsdelivr.net/npm/graphql-playground-react@1.7.42/build/static/js/middleware.js"></script>'
              '</head><body><div id="root"></div><script>window.addEventListener("load", function () {'
              'GraphQLPlayground.init(document.getElementById("root"), { endpoint: location.pathname }) })</script>'
              "</body></html>")  # fmt: skip
SANDBOX = ("<!DOCTYPE html><html lang=en><head><meta charset=utf-8/><title>Apollo Server</title></head>"
           '<body><div style="width:100vw;height:100vh" id="embeddableSandbox"></div>'
           '<script src="https://embeddable-sandbox.cdn.apollographql.com/_latest/embeddable-sandbox.umd.production.min.js"></script>'
           '<script>new window.EmbeddedSandbox({ target: "#embeddableSandbox", initialEndpoint: location.href });</script>'
           "</body></html>")  # fmt: skip
IDES = {("gx-gqlopen", "/graphql"): GRAPHIQL, ("gx-playground", "/v1/graphql"): PLAYGROUND, ("gx-suggest2", "/graphql"): SANDBOX}
DOCS = ("<!doctype html><html><head><title>API docs</title></head><body><h1>Our GraphQL API</h1>"
        "<p>Introspection is disabled in production. A development answer looks like this:</p><pre>"
        + html.escape('{"data":{"__schema":{"queryType":{"name":"Query"}}}}')
        + "</pre></body></html>")  # fmt: skip


def run(query: str, variables: dict | None, mode: str) -> tuple[int, dict]:
    try:
        doc = parse(query)
    except GraphQLError as e:
        return 400, {"errors": [e.formatted]}
    rules = list(specified_rules) + ([NoSchemaIntrospectionCustomRule] if mode in (CLOSED, MASKED) else [])
    errors = validate(SCHEMA, doc, rules)
    if errors:
        out = [e.formatted for e in errors]
        if mode == MASKED:  # what Apollo's hideSchemaDetailsFromClientErrors / GraphQL Armor do
            for e in out:
                e["message"] = e["message"].split(" Did you mean", 1)[0]
        return 400, {"errors": out}
    res = execute(SCHEMA, doc, root_value=ROOT, variable_values=variables)
    out: dict = {"data": res.data}
    if res.errors:
        out["errors"] = [e.formatted for e in res.errors]
    return 200, out


class Handler(BaseHTTPRequestHandler):
    server_version = "gqllab"
    sys_version = ""

    def site(self) -> str:
        return (self.headers.get("Host") or "").split(":")[0].removesuffix(".lab.test")

    def send(self, status: int, body: str, ctype: str = "application/json") -> None:
        b = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, fmt: str, *args: object) -> None:
        sys.stderr.write("gqllab %s %s\n" % (self.headers.get("Host"), fmt % args))

    def page(self, path: str) -> bool:
        if path == "/":
            self.send(200, f"<!doctype html><html><head><title>{self.site()}</title></head><body>"
                           f"<h1>{self.site()}</h1><a href='/about?lang=en'>About</a></body></html>", "text/html")  # fmt: skip
            return True
        if path == "/about":
            self.send(200, "<!doctype html><html><body><p>A GuardHub lab shop.</p></body></html>", "text/html")
            return True
        if self.site() == "av-gql2" and path == "/gql":
            self.send(200, DOCS, "text/html")
            return True
        return False

    def do_GET(self) -> None:  # noqa: N802
        u = urllib.parse.urlsplit(self.path)
        if self.page(u.path):
            return
        mode = ENDPOINTS.get(self.site(), {}).get(u.path)
        if mode is None:
            return self.send(404, '{"errors":[{"message":"Not found"}]}')
        if mode == POST_ONLY:
            return self.send(405, '{"errors":[{"message":"GraphQL only accepts POST requests."}]}')
        q = urllib.parse.parse_qs(u.query).get("query", [""])[0]
        ide = IDES.get((self.site(), u.path))
        if not q and ide and "text/html" in (self.headers.get("Accept") or ""):
            return self.send(200, ide, "text/html")
        if not q:
            return self.send(400, '{"errors":[{"message":"Must provide query string."}]}')
        status, out = run(q, None, mode)
        self.send(status, json.dumps(out))

    def do_POST(self) -> None:  # noqa: N802
        u = urllib.parse.urlsplit(self.path)
        mode = ENDPOINTS.get(self.site(), {}).get(u.path)
        if mode is None:
            return self.send(404, '{"errors":[{"message":"Not found"}]}')
        try:
            n = min(int(self.headers.get("Content-Length") or 0), 65536)
            body = json.loads(self.rfile.read(n) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return self.send(400, '{"errors":[{"message":"Body must be JSON."}]}')
        status, out = run(str(body.get("query") or ""), body.get("variables"), mode)
        self.send(status, json.dumps(out))


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1]) if len(sys.argv) > 1 else 80), Handler).serve_forever()  # noqa: S104 (lab)
