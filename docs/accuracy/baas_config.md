# `baas_config` accuracy

Lab source revision `ee858e99ffec`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 6 | 0 | 0 | 0 | 0 | 272 | 266 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `hasura_admin_secret_exposed` | 1 | 0 | 0 |
| `supabase_access_token_exposed` | 1 | 0 | 0 |
| `supabase_service_role_key_exposed` | 4 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (6)

- `ks-baas-bundle` / `supabase_service_role_key_exposed` at `https://ks-baas-bundle.lab.test/static/app.js#supabase_service_role_jwt`: /static/app.js line 2: a JWT whose payload has iss 'supabase', role 'service_role', exp 2033 (oracles/baas (Supabase API-keys and JWT-claims docs, PyJWT decode)).
- `ks-baas-hasura` / `hasura_admin_secret_exposed` at `https://ks-baas-hasura.lab.test/static/app.js#hasura_admin_secret`: BaaS oracle (own tokeniser, written from Hasura's admin-secret docs): /static/app.js gives the x-hasura-admin-secret header a literal 32-character random value.
- `ks-baas-inline` / `supabase_service_role_key_exposed` at `https://ks-baas-inline.lab.test/#supabase_service_role_jwt`: the home page's inline script: iss 'supabase', role 'service_role', exp 2033 (oracles/baas (Supabase API-keys and JWT-claims docs, PyJWT decode)).
- `ks-baas-secret` / `supabase_service_role_key_exposed` at `https://ks-baas-secret.lab.test/static/app.js#supabase_secret_key`: /static/app.js line 2: an sb_secret_ key, Supabase's documented secret-key prefix (oracles/baas (Supabase API-keys and JWT-claims docs, PyJWT decode)).
- `ks-baas-smap` / `supabase_service_role_key_exposed` at `https://ks-baas-smap.lab.test/static/app.min.js.map#supabase_service_role_jwt`: ../src/admin.ts in the source map: iss 'supabase', role 'service_role', exp 2033 (oracles/baas (Supabase's published key formats, PyJWT)).
- `ks-baas-token` / `supabase_access_token_exposed` at `https://ks-baas-token.lab.test/static/app.js#supabase_access_token`: /static/app.js line 2: sbp_ and 40 hexadecimal characters, the shape Supabase's CLI checks (oracles/baas (Supabase's published key formats, PyJWT)).

