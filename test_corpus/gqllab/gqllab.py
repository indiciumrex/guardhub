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
ENDPOINTS = {
    "av-gql": {"/graphql": OPEN, "/v1/graphql": OPEN, "/api/graphql": CLOSED},  # VULN: /graphql, /v1/graphql
    "av-gql2": {"/api/graphql": OPEN, "/graphql": POST_ONLY},  # VULN: /api/graphql; /graphql (outside: POST only)
    "av-gql-closed": {p: CLOSED for p in ("/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1", "/gql")},
}
DOCS = ("<!doctype html><html><head><title>API docs</title></head><body><h1>Our GraphQL API</h1>"
        "<p>Introspection is disabled in production. A development answer looks like this:</p><pre>"
        + html.escape('{"data":{"__schema":{"queryType":{"name":"Query"}}}}')
        + "</pre></body></html>")  # fmt: skip


def run(query: str, variables: dict | None, mode: str) -> tuple[int, dict]:
    try:
        doc = parse(query)
    except GraphQLError as e:
        return 400, {"errors": [e.formatted]}
    rules = list(specified_rules) + ([NoSchemaIntrospectionCustomRule] if mode == CLOSED else [])
    errors = validate(SCHEMA, doc, rules)
    if errors:
        return 400, {"errors": [e.formatted for e in errors]}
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
