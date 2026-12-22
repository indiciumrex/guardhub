# `oidc_config` accuracy

Lab source revision `cf3a6052b9e7`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 10 | 0 | 0 | 0 | 0 | 277 | 268 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `oidc_alg_none_advertised` | 1 | 0 | 0 |
| `oidc_endpoint_insecure` | 3 | 0 | 0 |
| `oidc_pkce_s256_missing` | 1 | 0 | 0 |
| `oidc_private_key_published` | 3 | 0 | 0 |
| `oidc_weak_signing_key` | 2 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (10)

- `oi-dexhttp` / `oidc_endpoint_insecure` at `https://oi-dexhttp.lab.test/.well-known/openid-configuration`: Dex builds every address from its issuer, so all of them are http:// in a document served over https.
- `oi-none` / `oidc_alg_none_advertised` at `https://oi-none.lab.test/.well-known/openid-configuration`: OIDC oracle: token_endpoint_auth_signing_alg_values_supported lists none (Discovery section 3, RFC 8414 section 2).
- `oi-oauth` / `oidc_endpoint_insecure` at `https://oi-oauth.lab.test/.well-known/oauth-authorization-server`: token_endpoint and revocation_endpoint are http:// addresses in a document served over https.
- `oi-oauth` / `oidc_weak_signing_key` at `https://oi-oauth.lab.test/keys`: the signing key has 1024 bits (OpenSSL's key size).
- `oi-oct` / `oidc_private_key_published` at `https://oi-oct.lab.test/keys`: a key of type oct is the signing secret itself (RFC 7518 section 6.4).
- `oi-plain` / `oidc_pkce_s256_missing` at `https://oi-plain.lab.test/.well-known/openid-configuration`: code_challenge_methods_supported lists plain and not S256 (RFC 7636 section 4.2).
- `oi-priv` / `oidc_private_key_published` at `https://oi-priv.lab.test/keys`: the second key carries the private exponent that belongs to it (jwcrypto signs with it and the public half verifies).
- `oi-privec` / `oidc_private_key_published` at `https://oi-privec.lab.test/keys`: the only key carries its private value (jwcrypto signs with it and the public half verifies).
- `oi-realm` / `oidc_endpoint_insecure` at `https://oi-realm.lab.test/realms/master/.well-known/openid-configuration`: OIDC oracle: the document is only at Keycloak's default realm address; userinfo_endpoint is an http:// address in a document served over https.
- `oi-weak` / `oidc_weak_signing_key` at `https://oi-weak.lab.test/keys`: the signing key has 1024 bits (OpenSSL's key size); RFC 7518 section 3.3 requires 2048.

