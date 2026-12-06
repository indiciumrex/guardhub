"""Independent GraphQL introspection oracle for active_graphql (Gate M).

    python3 oracle_gql.py ORIGIN [ORIGIN ...] > gql-truth.tsv

Not the scanner's method: for every usual GraphQL path of each origin it POSTs the FULL standard
introspection query (the one GraphiQL and graphql-js's getIntrospectionQuery send) as a JSON body,
and separately tries the same query by GET. An endpoint is "open" when either answer is JSON whose
data.__schema.types is a non-empty list of named types (a whole schema, not one name). Rows:
origin, path, open|closed|none, methods that worked (post,get).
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


def schema_in(raw: bytes, ctype: str) -> bool:
    if "json" not in ctype.lower():
        return False
    try:
        types = json.loads(raw)["data"]["__schema"]["types"]
    except (ValueError, KeyError, TypeError):
        return False
    return isinstance(types, list) and any(isinstance(t, dict) and t.get("name") for t in types)


def ask(req: urllib.request.Request) -> tuple[int, bytes, str]:
    try:
        with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310 (lab origins only)
            return r.status, r.read(), r.headers.get("Content-Type", "")
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers.get("Content-Type", "")
    except OSError:
        return 0, b"", ""


def main() -> int:
    for origin in sys.argv[1:]:
        o = origin.rstrip("/")
        for path in PATHS:
            worked = []
            post = urllib.request.Request(o + path, data=json.dumps({"query": FULL}).encode(),
                                          headers={"Content-Type": "application/json"}, method="POST")  # fmt: skip
            st, raw, ct = ask(post)
            if st == 200 and schema_in(raw, ct):
                worked.append("post")
            got = ask(urllib.request.Request(o + path + "?" + urllib.parse.urlencode({"query": FULL})))
            if got[0] == 200 and schema_in(got[1], got[2]):
                worked.append("get")
            verdict = "open" if worked else ("closed" if st in (200, 400) and "json" in ct.lower() else "none")
            print(f"{o}\t{path}\t{verdict}\t{','.join(worked)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
