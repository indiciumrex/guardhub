# `active_graphql` accuracy

Lab source revision `fee50bd6591c`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 75.0% | 3 | 0 | 0 | 1 | 0 | 38 | 36 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `graphql_introspection_enabled` | 3 | 0 | 1 |

## False positives (0)

None.

## False negatives (1)

- `av-gql2` / `graphql_introspection_enabled` at `http://av-gql2.lab.test/graphql` (outside the declared scope): introspection is on, but the endpoint answers POST only (GET -> 405).

## True positives (3)

- `av-gql` / `graphql_introspection_enabled` at `http://av-gql.lab.test/graphql`: introspection is on (graphql-core without NoSchemaIntrospectionCustomRule), GET and POST.
- `av-gql` / `graphql_introspection_enabled` at `http://av-gql.lab.test/v1/graphql`: introspection is on, GET and POST.
- `av-gql2` / `graphql_introspection_enabled` at `http://av-gql2.lab.test/api/graphql`: introspection is on, GET and POST.

