# Check `oidc_config` — what a site's own login server publishes

- **Code:** `apps/scanner/internal/checks/oidc_config.go` · tests: `oidc_config_test.go`
- **i18n:** `checks.json` → `oidc_config` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0062, starter plan); passive, verified sites only (not on the observe-only list)

## What it detects

| Finding key | Severity | When |
|---|---|---|
| `oidc_private_key_published` | critical | the public key set holds a private RSA, EC or Ed25519 key, or a shared signing secret (`oct`) |
| `oidc_weak_signing_key` | high | an RSA signing key is under 2048 bits (RFC 7518 §3.3) |
| `oidc_endpoint_insecure` | medium | settings read over HTTPS name `http://` addresses (OpenID Connect Discovery 1.0 §3, RFC 8414 §2) |
| `oidc_pkce_s256_missing` | low | PKCE methods are listed without `S256` (RFC 7636 §4.2) |
| `oidc_alg_none_advertised` | medium | `none` is listed among the algorithms a client may sign its own authentication with (`token_`, `introspection_` or `revocation_endpoint_auth_signing_alg_values_supported`); Discovery §3 and RFC 8414 §2 forbid it there |

## How it works (GET only, at most 5 requests, all to the site itself)

1. `/.well-known/openid-configuration`; only if that is no usable document, `/.well-known/oauth-authorization-server`,
   then Keycloak's default realm, `/realms/master/.well-known/openid-configuration` and its pre-17 address
   `/auth/realms/master/…`.
2. The key set named by `jwks_uri`, only when it is on the same origin as the document.

No login is started, no token is requested and nothing is signed. A private key is proved offline: the private
part must belong to the public part beside it. The evidence names the key (`kid`) and its type, never its value.

## Not reported (false-positive discipline)

- a document whose `issuer` is another host: it describes somebody else's login server;
- a `d` that does not belong to the key, filler secrets, and short keys marked for encryption only;
- `localhost` addresses, and an `http://` issuer by itself (it is a name; nothing is sent to it);
- PKCE when the server does not mention it; `plain` next to `S256`;
- `none` where the standards allow it: ID token and request object algorithms, and the `none` client
  authentication *method* (public clients). A listed `none` is reported as listed: the check never sends a token
  to prove the server accepts it;
- a site served over plain HTTP: that is `tls_cert`'s finding.

## Ownership

No other check reads these addresses. `js_secrets` looks for private keys in pages and scripts only.

## Outside the declared scope

- login servers on another host (Auth0, Entra ID, Okta, Google): they are not this site, and are never contacted;
- servers under other paths, such as Keycloak realms other than `master`; a key set on another origin;
- older grant types (implicit, password): many servers list them without any app using them;
- shared secrets that are long but guessable (`weak_signing_keys` tests known keys on cookies).

## Validation (Gate L)

Fourteen `oi-*` lab targets: nine positive (`oi-realm`: found only at Keycloak's default realm; `oi-none`: `none`
for client authentication), five negative (`oi-noneok`: `none` only where it is allowed); two run a real Dex 2.46.1 server, one set up correctly
and one with its issuer left at `http://`. Keys are generated when the lab starts. Independent oracle (CI
header-truth): `test_corpus/oracles/oidc`, where jwcrypto signs with each suspected key and verifies with its
public half, and OpenSSL gives the key size; `compare.py` fails unless its keys equal the manifests'.
Scorecard: `docs/accuracy/oidc_config.md`.
