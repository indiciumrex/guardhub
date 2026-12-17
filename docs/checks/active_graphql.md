# Check `active_graphql` — GraphQL introspection open to anyone

- **Code:** `apps/scanner/internal/activescan/graphql.go` · tests: `graphql_test.go`, `internal/active/payloads_test.go` (`TestGraphqlPayloadsQueryOnly`)
- **i18n:** `checks.json` → `active_graphql` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0042); active (ADR-0008)
- **Finding key:** `graphql_introspection_enabled (low)`
- **Decision record:** [ADR-0008](../adr/0008-active-testing-safety.md)
- **Hand-over:** `graphql_introspection_enabled` is owned by the passive [`graphql_exposure`](graphql_exposure.md)
  (check-ids.json `"owner"`). This check stays switched off and is rebuilt around confirmed GraphQL injection
  before it is enabled; it stops reporting introspection then.

## What it detects

A GraphQL endpoint that answers introspection queries from anyone, so its whole schema — every
type, query, mutation, field and argument, internal ones included — can be downloaded.

## How it works

One GET per candidate endpoint: the usual mount paths (`/graphql`, `/api/graphql`, `/v1/graphql`,
`/graphql/v1`, `/gql`) and any same-origin page or point discovery saw whose path names graphql
or gql, at most 8. Each gets the catalogue's smallest introspection query,
`{__schema{queryType{name}}}` (`graphql.introspect`): a query, which GraphQL cannot use to change
data, asking for one name only. A finding needs HTTP 200, a JSON content type, and a JSON body
whose `data.__schema.queryType.name` is a non-empty string — an answer only a GraphQL engine that
executed the query produces. `TestGraphqlPayloadsQueryOnly` rejects any payload that is not a
plain query (no mutation, no subscription, no arguments).

## Not reported (false-positive discipline)

- introspection refused (errors, HTTP 400), a null schema, an HTML playground or documentation
  page that quotes an introspection answer, a redirect;
- an endpoint that takes queries only by POST (outside the declared scope: GET only, ADR-0008 §4;
  the lab lists one as `outside`);
- field suggestions ("Did you mean ...") and other GraphQL hardening topics (no independent oracle
  yet).

## Safety (every active check, ADR-0008)

Off everywhere until the founder's checkpoint (`SCANNER_ACTIVE_ENABLED`, `ACTIVE_TESTING_APPROVED`;
migration 0042 registers the module disabled); exactly the verified origin with ownership re-proven
per scan and a recorded consent; kill switch, 1 request/s, per-scan and per-module budgets, circuit
breaker, GET only, append-only request log; payloads only from the reviewed catalogue. It runs last
in the active order, so it never takes budget from a check that already meets Gate M.

## Validation (Gate M)

`test_corpus/active/run.sh` on the `gqllab` targets — a real GraphQL engine (graphql-core 3.2.14):
`av-gql` (introspection on at two paths, off at a third that still serves queries), `av-gql2` (on at
one path; on but POST-only at another, listed as outside; an HTML documentation decoy) and
`av-gql-closed` (off everywhere: the clean target) — and every other lab target as a
false-positive control. ZAP's GraphQL rule (50007-1) is alpha, informational and asks by POST, so it
is not the oracle: `test_corpus/oracles/graphql/oracle_gql.py` POSTs (and GETs) the full standard
introspection query to every origin's usual paths, and `compare_gql.py` fails the run unless the
endpoints it finds open are exactly the manifests' expectations. Scorecards: `docs/accuracy-active/`.
