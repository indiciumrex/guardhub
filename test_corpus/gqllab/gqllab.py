"""GraphQL lab targets for active_graphql, GraphQL injection (ADR-0008 §9). Lab network only.

A real GraphQL engine (graphql-core, the reference implementation's Python port, pinned in the
Dockerfile) behind a stdlib HTTP server, over a read-only SQLite table. productByName(name) and
productsByCategory(category) are resolved either by concatenating the argument into the SQL text
(INJ: SQL injection) or by a bound parameter (BOUND: safe), per endpoint and field; lookup(code) is
a validator that refuses any quote with a database-looking message (the doubled quote too): the
false-positive control for the scanner's quote/doubled-quote rule. Each endpoint's setting is lab design data, written here and nowhere else:

  av-gql         /graphql: introspection ON, GET and POST, productByName INJ    (VULN)
                 /v1/graphql: introspection ON, productByName BOUND             (safe)
                 /api/graphql: introspection OFF, productByName INJ             (VULN, outside:
                 without the schema the check does not know the arguments)
  av-gql2        /api/graphql: introspection ON, productByName BOUND            (safe)
                 and productsByCategory INJ (nullable ID argument, list answer) (VULN)
                 /graphql: introspection ON, POST only (GET -> 405), productByName INJ
                                                                                 (VULN, by the
                 GraphQL POST lane, ADR-0008 §4)
                 /gql: an HTML documentation page that quotes an introspection answer (safe)
  av-gql-closed  every usual path: introspection OFF, productByName BOUND       (safe)

The manifests (test_corpus/active/manifests/av-gql*.yaml) list exactly the VULN lines; the
independent client test_corpus/oracles/graphql/oracle_gql.py confirms each by its own method (the
full standard introspection query by POST, then a true/false boolean pair in each String/ID
argument, compared on the data returned).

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
import sqlite3
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from graphql import build_schema, execute, parse, specified_rules, validate
from graphql.error import GraphQLError
from graphql.validation import NoSchemaIntrospectionCustomRule

SCHEMA = build_schema("""
type Product { id: Int!, name: String!, price: Float!, category: ID! }
type Query {
  product(id: Int!): Product, products: [Product!]!,
  productByName(name: String!): Product, lookup(code: String!): String,
  productsByCategory(category: ID): [Product!]!
}
""")
PRODUCTS = [{"id": 1, "name": "apple", "price": 1.5, "category": "fruit"},
            {"id": 2, "name": "pear", "price": 2.0, "category": "fruit"}]
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE products (id INTEGER, name TEXT, price REAL, category TEXT)")
DB.executemany("INSERT INTO products VALUES (:id, :name, :price, :category)", PRODUCTS)
DB.execute("PRAGMA query_only = ON")  # nothing a query sends can change the table
DB_LOCK = threading.Lock()
COLS = ("id", "name", "price", "category")
# (site, path) -> the fields whose argument is concatenated into the SQL text: the VULN lines
INJECTABLE = {
    ("av-gql", "/graphql"): {"productByName"},
    ("av-gql", "/api/graphql"): {"productByName"},
    ("av-gql2", "/graphql"): {"productByName"},
    ("av-gql2", "/api/graphql"): {"productsByCategory"},
}


def select(column: str, value: str, inj: bool) -> list[dict]:
    with DB_LOCK:
        if inj:  # the vulnerability: the argument becomes SQL text
            rows = DB.execute(f"SELECT id, name, price, category FROM products WHERE {column} = '{value}'").fetchall()  # noqa: S608 (lab VULN)
        else:
            rows = DB.execute(f"SELECT id, name, price, category FROM products WHERE {column} = ?", (value,)).fetchall()  # noqa: S608 (column is a constant)
    return [dict(zip(COLS, r, strict=True)) for r in rows]


def by_name(name: str, inj: bool) -> dict | None:
    rows = select("name", name, inj)
    return rows[0] if rows else None


def lookup(code: str) -> str | None:
    if "'" in code:  # refuses any quote, the doubled one too: no SQL behind it
        raise GraphQLError("unrecognized token: quotes are not allowed in a code")
    return None


def root(inj: set[str]) -> dict:
    return {
        "product": lambda _info, id: next((p for p in PRODUCTS if p["id"] == id), None),
        "products": lambda _info: PRODUCTS,
        "productByName": lambda _info, name: by_name(name, "productByName" in inj),
        "productsByCategory": lambda _info, category=None: (
            PRODUCTS if category is None else select("category", category, "productsByCategory" in inj)
        ),
        "lookup": lambda _info, code: lookup(code),
    }

OPEN, CLOSED, POST_ONLY = "open", "closed", "post-only"
MASKED = "closed-masked"  # introspection off AND "Did you mean" removed from error messages
ENDPOINTS = {
    "av-gql": {"/graphql": OPEN, "/v1/graphql": OPEN, "/api/graphql": CLOSED},  # VULN: /graphql productByName
    "av-gql2": {"/api/graphql": OPEN, "/graphql": POST_ONLY},  # VULN: /graphql productByName (by POST)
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


def run(query: str, variables: dict | None, mode: str, inj: set[str] | None = None) -> tuple[int, dict]:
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
    res = execute(SCHEMA, doc, root_value=root(inj or set()), variable_values=variables)
    out: dict = {"data": res.data}
    if res.errors:
        out["errors"] = [e.formatted for e in res.errors]
    return 200, out


class Handler(BaseHTTPRequestHandler):
    server_version = "gqllab"
    sys_version = ""

    def site(self) -> str:
        return (self.headers.get("Host") or "").split(":")[0].removesuffix(".lab.test")

    def inj(self, path: str) -> set[str]:
        return INJECTABLE.get((self.site(), path), set())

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
        try:
            variables = json.loads(urllib.parse.parse_qs(u.query).get("variables", ["null"])[0])
        except json.JSONDecodeError:
            return self.send(400, '{"errors":[{"message":"variables must be JSON."}]}')
        status, out = run(q, variables, mode, self.inj(u.path))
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
        status, out = run(str(body.get("query") or ""), body.get("variables"), mode, self.inj(u.path))
        self.send(status, json.dumps(out))


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1]) if len(sys.argv) > 1 else 80), Handler).serve_forever()  # noqa: S104 (lab)
