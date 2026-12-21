# `graphql_exposure` accuracy

Lab source revision `a372a02c51bd`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 88.9% | 8 | 0 | 0 | 1 | 0 | 266 | 261 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `graphql_field_suggestions` | 2 | 0 | 0 |
| `graphql_ide_exposed` | 3 | 0 | 0 |
| `graphql_introspection_enabled` | 3 | 0 | 1 |

## False positives (0)

None.

## False negatives (1)

- `gx-postonly` / `graphql_introspection_enabled` at `https://gx-postonly.lab.test/graphql` (outside the declared scope): gqllab.py ENDPOINTS gx-postonly /graphql = POST_ONLY: the schema is open by POST (oracle: full introspection by POST answers), but GET gets 405. Declared scope: GET only (docs/checks/graphql_exposure.md); a miss lowers recall (all), not the gated recall.

## True positives (8)

- `gx-gqlopen` / `graphql_ide_exposed` at `https://gx-gqlopen.lab.test/graphql`: gqllab.py IDES (gx-gqlopen, /graphql) = GRAPHIQL: GraphiQL 3.7.1's CDN page (graphiql.min.js/.css, GraphiQL.createFetcher) for GET without a query and Accept: text/html, on an endpoint that answers {__typename} by GET. Oracle: html.parser finds the graphiql assets.
- `gx-gqlopen` / `graphql_introspection_enabled` at `https://gx-gqlopen.lab.test/graphql`: gqllab.py ENDPOINTS gx-gqlopen /graphql = OPEN: no NoSchemaIntrospectionCustomRule, queries by GET and POST. Oracle (oracle_gql_passive.py): the full standard introspection query answers a schema by POST and by GET.
- `gx-playground` / `graphql_ide_exposed` at `https://gx-playground.lab.test/v1/graphql`: gqllab.py IDES (gx-playground, /v1/graphql) = PLAYGROUND: graphql-playground-react 1.7.42's middleware page (GraphQLPlayground.init) for Accept: text/html. Oracle: html.parser finds the graphql-playground assets.
- `gx-playground` / `graphql_introspection_enabled` at `https://gx-playground.lab.test/api/graphql`: gqllab.py ENDPOINTS gx-playground /api/graphql = OPEN (a second endpoint, not a redirect). Oracle: schema by POST and by GET.
- `gx-playground` / `graphql_introspection_enabled` at `https://gx-playground.lab.test/v1/graphql`: gqllab.py ENDPOINTS gx-playground /v1/graphql = OPEN. Oracle: the full introspection query answers a schema by POST and by GET.
- `gx-suggest` / `graphql_field_suggestions` at `https://gx-suggest.lab.test/api/graphql`: gqllab.py ENDPOINTS gx-suggest /api/graphql = CLOSED: introspection refused, error messages unmasked (graphql-core 3.2.14: "Cannot query field 'directive' on type '__Schema'. Did you mean 'directives'?" as the SECOND error, after the introspection one). Oracle: a different misspelt field ({__schema{quryType{name}}}) gets a "Did you mean" by GET and by POST, introspection closed.
- `gx-suggest2` / `graphql_field_suggestions` at `https://gx-suggest2.lab.test/graphql`: gqllab.py ENDPOINTS gx-suggest2 /graphql = CLOSED (suggestions unmasked). Oracle: "Did you mean" for a misspelt field by GET and POST, introspection closed.
- `gx-suggest2` / `graphql_ide_exposed` at `https://gx-suggest2.lab.test/graphql`: gqllab.py IDES (gx-suggest2, /graphql) = SANDBOX: Apollo Server's embedded-Sandbox landing page (embeddable-sandbox.cdn.apollographql.com, new window.EmbeddedSandbox) for Accept: text/html. Oracle: html.parser finds the Sandbox script.

