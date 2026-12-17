"""Independent ground truth for graphql_exposure (Gate L, CI header-truth). Lab origins only.

    python3 oracle_gql_passive.py ORIGIN [ORIGIN ...] > gql.json

Not the scanner's method. For every mount path graphql_exposure declares
(docs/checks/graphql_exposure.md) on each origin:

  - GraphQL at all: a POSTed {__typename} (JSON body) answered with data, and the same query by GET
    (the check's declared scope is GET; a POST-only endpoint is noted, never a key).
  - introspection: the FULL standard introspection query (the one GraphiQL and graphql-js's
    getIntrospectionQuery send) answers a schema whose types are a non-empty named list, by POST and by
    GET; the key needs GET.
  - field suggestions: a different unknown-field probe from the check's ({__schema{quryType{name}}},
    "queryType" misspelt), POSTed and by GET; every error message is read for a "Did you mean" that
    names a field. Truth only when introspection is closed (the check's declared rule: an open schema
    makes suggestions moot).
  - IDE: GET with Accept: text/html, parsed with Python's html.parser: a <script src>/<link href> of an
    IDE's own package, or an inline script that starts it. Truth only on a path that answers GraphQL by
    GET.

Output (merged by oracles/headers/compare.py): {origin: {"gql_keys": ["<key>:<path>", ...], "notes": [...]}}.
TLS is not judged here: certificates are not verified (the lab's CA, expired and self-signed targets).
"""

from __future__ import annotations

import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

PATHS = ("/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1", "/api/v1/graphql", "/gql", "/query")

FULL = """query IntrospectionQuery {
  __schema {
    queryType { name } mutationType { name } subscriptionType { name }
    types { ...FullType }
    directives { name description locations args { ...InputValue } }
  }
}
fragment FullType on __Type {
  kind name description
  fields(includeDeprecated: true) { name description args { ...InputValue } type { ...TypeRef } isDeprecated deprecationReason }
  inputFields { ...InputValue }
  interfaces { ...TypeRef }
  enumValues(includeDeprecated: true) { name description isDeprecated deprecationReason }
  possibleTypes { ...TypeRef }
}
fragment InputValue on __InputValue { name description type { ...TypeRef } defaultValue }
fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name ofType { kind name } } } }
"""
TYPENAME = "{ __typename }"
MISSPELT = "{ __schema { quryType { name } } }"
SUGGESTION = re.compile(r"Did you mean\s+[\"'`]?[_A-Za-z]")
# IDE packages (asset URL substrings) and start-up calls, per product
IDES = (
    ("GraphiQL", ("graphiql",), ("GraphiQL.createFetcher", "renderYogaGraphiQL")),
    ("GraphQL Playground", ("graphql-playground",), ("GraphQLPlayground.init",)),
    ("Apollo Sandbox", ("embeddable-sandbox.cdn.apollographql.com",), ("EmbeddedSandbox",)),
    ("Altair", ("altair",), ("AltairGraphQL.init",)),
)
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
CTX.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED  # the lab's legacy-TLS targets
CTX.set_ciphers("ALL:@SECLEVEL=0")


def fetch(req: urllib.request.Request) -> tuple[int, bytes, str]:
    try:
        with urllib.request.urlopen(req, timeout=10, context=CTX) as r:  # noqa: S310 (lab origins only)
            return r.status, r.read(), r.headers.get("Content-Type", "")
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers.get("Content-Type", "")
    except OSError:
        return 0, b"", ""


def post(url: str, query: str) -> dict | None:
    req = urllib.request.Request(url, data=json.dumps({"query": query}).encode(),
                                 headers={"Content-Type": "application/json", "Accept": "application/json"}, method="POST")  # fmt: skip
    return as_json(*fetch(req))


def get(url: str, query: str) -> dict | None:
    req = urllib.request.Request(url + "?" + urllib.parse.urlencode({"query": query}), headers={"Accept": "application/json"})
    return as_json(*fetch(req))


def as_json(status: int, raw: bytes, ctype: str) -> dict | None:
    if not status or "json" not in ctype.lower():
        return None
    try:
        doc = json.loads(raw)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def answered(doc: dict | None) -> bool:
    data = (doc or {}).get("data")
    return isinstance(data, dict) and isinstance(data.get("__typename"), str) and bool(data["__typename"])


def schema(doc: dict | None) -> bool:
    try:
        types = doc["data"]["__schema"]["types"]  # type: ignore[index]
    except (TypeError, KeyError):
        return False
    return isinstance(types, list) and any(isinstance(t, dict) and t.get("name") for t in types)


def suggests(doc: dict | None) -> bool:
    errors = (doc or {}).get("errors")
    return isinstance(errors, list) and any(isinstance(e, dict) and SUGGESTION.search(str(e.get("message", ""))) for e in errors)


class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.refs: list[str] = []
        self.inline: list[str] = []
        self._script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if tag == "script":
            self._script = True
            if a.get("src"):
                self.refs.append(a["src"] or "")
        elif tag == "link" and a.get("href"):
            self.refs.append(a["href"] or "")

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._script = False

    def handle_data(self, data: str) -> None:
        if self._script:
            self.inline.append(data)


def ide(url: str) -> str | None:
    status, raw, ctype = fetch(urllib.request.Request(url, headers={"Accept": "text/html"}))
    if status != 200 or "html" not in ctype.lower():
        return None
    p = Page()
    p.feed(raw.decode("utf-8", "replace"))
    code = "\n".join(p.inline)
    for product, packages, calls in IDES:
        if any(pkg in ref.lower() for ref in p.refs for pkg in packages) or any(c in code for c in calls):
            return product
    return None


def measure(origin: str) -> dict:
    keys: list[str] = []
    notes: list[str] = []
    reachable = fetch(urllib.request.Request(origin + "/"))[0] != 0
    if not reachable:
        # not "fetch failed": the other oracles judge whether this origin was measured; GraphQL
        # truth is asserted only where an expectation names it (a gx-* target unreachable here
        # shows as a MISMATCH)
        return {"gql_keys": [], "notes": ["graphql oracle: origin unreachable"]}
    for path in PATHS:
        url = origin + path
        by_post, by_get = answered(post(url, TYPENAME)), answered(get(url, TYPENAME))
        if not (by_post or by_get):
            continue
        open_post, open_get = schema(post(url, FULL)), by_get and schema(get(url, FULL))
        notes.append(f"{path}: GraphQL (post={by_post}, get={by_get}), introspection (post={open_post}, get={open_get})")
        if not by_get:
            notes.append(f"{path}: answers by POST only: outside graphql_exposure's GET scope")
            continue
        if open_get:
            keys.append(f"graphql_introspection_enabled:{path}")
        elif not open_post and suggests(get(url, MISSPELT)):
            keys.append(f"graphql_field_suggestions:{path}")
            notes.append(f"{path}: suggestions (POST agrees: {suggests(post(url, MISSPELT))})")
        product = ide(url)
        if product:
            keys.append(f"graphql_ide_exposed:{path}")
            notes.append(f"{path}: IDE {product}")
    return {"gql_keys": sorted(keys), "notes": notes}


def main() -> int:
    print(json.dumps({o.rstrip("/"): measure(o.rstrip("/")) for o in sys.argv[1:]}, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
