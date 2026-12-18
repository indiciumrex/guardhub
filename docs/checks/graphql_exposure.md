# Check `graphql_exposure` — GraphQL endpoints that reveal their schema

- **Code:** `apps/scanner/internal/checks/graphql_exposure.go` · tests: `graphql_exposure_test.go`
- **i18n:** `checks.json` → `graphql_exposure` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** its own passive module, starter plan, ships disabled (migration 0052) until its scorecard meets the gate
- **Finding keys:** `graphql_introspection_enabled (low)`, `graphql_field_suggestions (low)`, `graphql_ide_exposed (low)`
- **Single owner:** owns `graphql_introspection_enabled`, which `active_graphql` reported before
  (`check-ids.json` `"owner": "graphql_exposure"`). The exposure is a misconfiguration readable with one
  read-only GET, so the passive suite owns it; `active_graphql` keeps only confirmed-exploitable findings
  and now tests GraphQL injection ([`active_graphql`](active_graphql.md), `graphql_sqli`). Active scans
  are separate jobs, so the hand-over is not the same-scan filter (`checks.ApplyOwnership`):
  `active_graphql` no longer sends the introspection-only query or reports the key.

## What it detects

- `graphql_introspection_enabled`: the endpoint answers introspection queries from anyone, so the whole
  schema can be downloaded.
- `graphql_field_suggestions`: introspection is refused, but error messages still suggest field names
  ("Did you mean ...?"), so the schema can be rebuilt word by word (Clairvoyance). Not reported when
  introspection is on: the schema is already open.
- `graphql_ide_exposed`: the endpoint serves an in-browser IDE — GraphiQL (incl. GraphQL Yoga's),
  GraphQL Playground, Apollo Sandbox, Altair — to browsers, wired to the live API.

## How it works (GET only, read-only queries)

For each usual mount path (`/graphql`, `/api/graphql`, `/v1/graphql`, `/graphql/v1`, `/api/v1/graphql`,
`/gql`, `/query`):

1. `GET <path>?query=query{__typename}` — the endpoint is examined only when the answer is HTTP 200 JSON
   whose `data.__typename` is a non-empty string (what every GraphQL engine answers). One request per
   path when nothing answers. Two paths that redirect to one endpoint are examined once.
2. `GET <path>?query=query{__schema{types{name}}}` — introspection open when the JSON answer's
   `data.__schema.types` lists named types including the built-in `__Schema`.
3. Only when introspection is refused: `GET <path>?query=query{__schema{directive}}` (graphql-cop's
   probe: `__Schema` has `directives`) — suggestions on when any error message about `directive` says
   "Did you mean". Every error is read, not just the first: a server that refuses introspection reports
   that error first and the suggestion second.
4. `GET <path>` with `Accept: text/html` (`probe.Client.GetAccept`, the only header it sets) — an IDE when
   the HTML page's `<script src>`/`<link href>` load the IDE's own assets or an inline `<script>` makes
   its start-up call. Read with an HTML tokenizer: text, comments and other attributes are never matched.

## Not reported (false-positive discipline)

- introspection refused (errors, HTTP 400), a null schema, a types list without `__Schema`, an HTML page
  quoting an introspection answer;
- suggestion masking (the error names the unknown field without suggesting another), suggestions about
  other fields, an HTML help page;
- documentation that mentions or quotes an IDE's markup as text; an IDE page served as text/plain or
  behind a 401; a soft-404 catch-all.

## Outside the declared scope

- endpoints that accept queries only by POST, including Apollo Server 4's default CSRF prevention for GET
  (ADR-0008 §4 keeps POST in the active lane); the lab lists one as `outside`;
- IDEs served at a different path from the endpoint they talk to (`/graphiql` next to `/graphql`);
- mount paths outside the list above.

## Validation (Gate L)

The `gx-*` lab targets (`test_corpus/nginx/gx.conf`): hardened nginx sites like `clean.lab.test` that
pass GraphQL paths to `gqllab` (graphql-core 3.2.14, a real engine; each endpoint's settings are lab design
data in `gqllab.py`). Positives: introspection with GraphiQL, introspection with GraphQL Playground,
introspection at a second path, suggestions with introspection off (two sites), Apollo Sandbox; negatives:
introspection off with suggestions masked, POST only (outside), a documentation page quoting every marker.
Every other lab target is a false-positive control. Independent oracle (CI header-truth):
`test_corpus/oracles/graphql/oracle_gql_passive.py` — not the scanner's method: it POSTs the full standard
introspection query, asks GET support separately, reads every error of a POSTed unknown-field query, and
parses the HTML IDE page with Python's own parser; `compare.py` fails unless its keys equal the manifests'.
