# `active_graphql` accuracy

Lab source revision `474508ad5148`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 75.0% | 3 | 0 | 0 | 1 | 0 | 41 | 39 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `graphql_sqli` | 3 | 0 | 1 |

## False positives (0)

None.

## False negatives (1)

- `av-gql` / `graphql_sqli` at `http://av-gql.lab.test/api/graphql?productByName.name` (outside the declared scope): the same concatenated SQL, behind an endpoint with introspection off.

## True positives (3)

- `av-gql` / `graphql_sqli` at `http://av-gql.lab.test/graphql?productByName.name`: productByName concatenates its name argument into SQL: a quote breaks the query, a true condition returns a row.
- `av-gql2` / `graphql_sqli` at `http://av-gql2.lab.test/api/graphql?productsByCategory.category`: productsByCategory concatenates its nullable ID argument into SQL (list answer); productByName on the same endpoint is bound.
- `av-gql2` / `graphql_sqli` at `http://av-gql2.lab.test/graphql?productByName.name`: POST only; productByName concatenates its name argument into SQL.

