# Check `active_graphql` — SQL injection through a GraphQL query argument

- **Code:** `apps/scanner/internal/activescan/graphql.go` · the GraphQL lane: `internal/active/graphql.go` · tests: `graphql_test.go` (both packages), `internal/active/payloads_test.go` (`TestGraphqlPayloadsQueryOnly`)
- **i18n:** `checks.json` → `active_graphql` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0042; renamed "GraphQL injection" by migration 0053); active (ADR-0008); not offered to customers until a published terms version covers GraphQL POSTs
- **Finding key:** `graphql_sqli (high)` — params `path`, `field`, `arg`, `method`
- **Decision record:** [ADR-0008](../adr/0008-active-testing-safety.md) (§4 GraphQL lane, §5, §9)
- **Hand-over:** `graphql_introspection_enabled` is owned by the passive [`graphql_exposure`](graphql_exposure.md)
  (check-ids.json `"owner"`); this check no longer reports it.

## What it detects

A GraphQL query whose String or ID argument is put into an SQL query as text: a single quote in the
argument makes the database fail, so an attacker can change the query through the public API and read
data it was never meant to return.

## How it works

1. **Endpoints:** the usual mount paths (`/graphql`, `/api/graphql`, `/v1/graphql`, `/graphql/v1`,
   `/gql`) and any same-origin page or point discovery saw whose path names graphql or gql, at most 8.
2. **Schema:** one read-only introspection query (`graphql.schema`) asks for the query root's field
   names, their arguments' names and types, and the kind of what they return. By GET; by JSON POST
   only where GET answered 405 (the narrow GraphQL lane, ADR-0008 §4).
3. **Arguments:** up to 4 String/ID arguments of query fields that need no other argument, sorted.
4. **Probe:** for each, the lane builds `query($v:T){field(arg:$v)}` (plus `{__typename}` for an
   object) and sends, as the variable, the word `gh7q`, then `gh7q'`, then `gh7q''`.
5. **Finding:** the quote's answer carries a database error (decoded GraphQL error messages) that the
   word's and the doubled quote's answers do not, and word and control answer with the same status.

Never a mutation or subscription (the lane builds queries only), never a session cookie, no boolean or
tautology condition, at most 3 requests per argument and 16 POSTs per endpoint.

## Not reported (false-positive discipline)

- a validator or echo that answers every quote alike (the doubled quote shows it too);
- a database error the plain word already shows;
- bound parameters (no error);
- an endpoint with introspection off (outside: the check cannot learn the arguments; the lab lists
  one as `outside`);
- open introspection itself (the passive `graphql_exposure` finding).

## Safety (every active check, ADR-0008)

Off everywhere until the founder's checkpoint (`SCANNER_ACTIVE_ENABLED`, `ACTIVE_TESTING_APPROVED`;
the module is registered disabled); exactly the verified origin with ownership re-proven per scan and
a recorded consent; kill switch, 1 request/s, per-scan and per-module budgets, circuit breaker; GET,
plus the GraphQL POST lane only where GET is refused; append-only request log (field.arg names, never
values); payloads only from the reviewed catalogue.

## Validation (Gate M)

`test_corpus/active/run.sh` on the `gqllab` targets — a real GraphQL engine (graphql-core 3.2.14) over a
read-only SQLite table: `av-gql` (`/graphql` concatenates `productByName`'s argument into SQL; `/v1/graphql`
binds it; `/api/graphql` concatenates behind introspection off, listed as outside), `av-gql2` (`/graphql`
POST only and concatenated, reached by the GraphQL lane; `/api/graphql` binds `productByName` but
concatenates `productsByCategory`'s nullable `ID` argument, a list answer; `/gql` a documentation page) and `av-gql-closed` (introspection off, bound: the clean target). `lookup(code)` on every endpoint
refuses any quote with a database-looking message: the decoy for the control rule. Every other lab
target is a false-positive control. ZAP has no GraphQL-argument injection oracle:
`test_corpus/oracles/graphql/oracle_gql.py` learns each schema by full introspection and tries a
true/false boolean pair per argument, judged on the data returned (never an error message), and
`compare_gql.py` fails the run unless the injectable arguments are exactly the manifests' expectations.
Scorecards: `docs/accuracy-active/`.
