"""Independent GraphQL injection oracle for active_graphql (Gate M).

    python3 oracle_gql.py ORIGIN [ORIGIN ...] > gql-truth.tsv

Not the scanner's method. The scanner reads database errors after a single quote; this client never
looks at an error message. For every usual GraphQL path of each origin it POSTs the FULL standard
introspection query (the one GraphiQL and graphql-js's getIntrospectionQuery send) as a JSON body,
falling back to GET. For every query-root field with a String or ID argument (other arguments all
optional) it sends three values in that argument, by the method that answered: an unknown word, the
word followed by a TRUE condition (`' OR '1'='1`) and by a FALSE one (`' AND '1'='2`). The argument
is injectable when the unknown word and the false condition return no data, the true condition
returns data, and no answer carries errors: the condition, not the word, decided the result. Lab
only. Rows: origin, path, field.arg, injectable|safe, method; or origin, path, -, closed|none, -.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.parse
import urllib.request

PATHS = ("/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1", "/gql")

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


def ask(o: str, path: str, query: str, variables: dict | None, method: str) -> tuple[int, dict | None]:
    body: dict = {"query": query}
    if variables is not None:
        body["variables"] = variables
    if method == "post":
        req = urllib.request.Request(o + path, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")  # fmt: skip
    else:
        q = {"query": query} | ({"variables": json.dumps(variables)} if variables is not None else {})
        req = urllib.request.Request(o + path + "?" + urllib.parse.urlencode(q))
    try:
        with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310 (lab origins only)
            status, raw, ctype = r.status, r.read(), r.headers.get("Content-Type", "")
    except urllib.error.HTTPError as e:
        status, raw, ctype = e.code, e.read(), e.headers.get("Content-Type", "")
    except OSError:
        return 0, None
    if "json" not in ctype.lower():
        return status, None
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, None


def unwrap(t: dict) -> dict:
    while t.get("ofType") and t.get("kind") in ("NON_NULL", "LIST"):
        t = t["ofType"]
    return t


def string_args(schema: dict) -> list[tuple[str, str, str, bool]]:
    types = {t["name"]: t for t in schema["types"] if t.get("name")}
    root = types.get((schema.get("queryType") or {}).get("name") or "", {})
    out = []
    for f in root.get("fields") or []:
        for a in f.get("args") or []:
            base = unwrap(a["type"])
            if base.get("kind") != "SCALAR" or base.get("name") not in ("String", "ID"):
                continue
            if any(o is not a and o["type"].get("kind") == "NON_NULL" for o in f["args"]):
                continue
            vt = base["name"] + ("!" if a["type"].get("kind") == "NON_NULL" else "")
            leaf = unwrap(f["type"]).get("kind") in ("SCALAR", "ENUM")
            out.append((f["name"], a["name"], vt, leaf))
    return out


def injectable(o: str, path: str, method: str, field: str, arg: str, vt: str, leaf: bool) -> bool:
    doc = f"query Q($x: {vt}) {{ {field}({arg}: $x){'' if leaf else ' { __typename }'} }}"
    got = []
    for v in ("zq9word", "zq9word' AND '1'='2", "zq9word' OR '1'='1"):
        status, ans = ask(o, path, doc, {"x": v}, method)
        if status != 200 or not isinstance(ans, dict) or ans.get("errors") or not isinstance(ans.get("data"), dict):
            return False
        got.append(ans["data"].get(field))
    word, false, true = got
    return word in (None, []) and false in (None, []) and true not in (None, [])


def main() -> int:
    for origin in sys.argv[1:]:
        o = origin.rstrip("/")
        for path in PATHS:
            schema, method, seen = None, "", 0
            for m in ("post", "get"):
                status, ans = ask(o, path, FULL, None, m)
                seen = max(seen, status)
                try:
                    schema = ans["data"]["__schema"]  # type: ignore[index]
                except (KeyError, TypeError):
                    schema = None
                if schema and schema.get("types"):
                    method = m
                    break
            if not method:
                print(f"{o}\t{path}\t-\t{'closed' if seen in (200, 400) else 'none'}\t-")
                continue
            for field, arg, vt, leaf in string_args(schema):
                verdict = "injectable" if injectable(o, path, method, field, arg, vt, leaf) else "safe"
                print(f"{o}\t{path}\t{field}.{arg}\t{verdict}\t{method}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
