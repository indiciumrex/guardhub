# Check `baas_config` — Supabase admin keys in website code

- **Code:** `apps/scanner/internal/checks/baas_config.go` · tests: `baas_config_test.go`
- **i18n:** `checks.json` → `baas_config` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0061, free plan, like `js_secrets`); passive, verified sites only (not on the observe-only list)

## What it detects

| Finding key | Severity | Recognised by |
|---|---|---|
| `supabase_service_role_key_exposed` | critical | the legacy `service_role` key: a JWT with `iss` = `supabase`, `role` = `service_role`, an algorithm other than `none`, a signature of at least 32 bytes and no `exp` in the past |
| | | a secret key: `sb_secret_` and at least 20 random characters |
| `supabase_access_token_exposed` | critical | an account access token: `sbp_` (or `sbp_oauth_`, `sbp_v0_`) and 40 random hexadecimal characters |

The first two skip Row Level Security, so they open the whole database and storage. The third acts as the
owner's Supabase account. Formats: Supabase's [API keys](https://supabase.com/docs/guides/getting-started/api-keys)
and [JWT fields](https://supabase.com/docs/guides/auth/jwt-fields) guides and its
[CLI source](https://github.com/supabase/cli).

## How it works (GET only, the site's own files only)

It reads what `js_secrets` reads (`pageSources`, shared code): the home page, at most 6 of its own scripts,
and the original source their source maps embed. **Supabase and Firebase are never contacted** (founder's
ruling, 2026-12-20, the same as `cloud_storage`'s): the key is not used or tested, and
`TestBaaSReadsOnlyTheSite` proves that only the site's files are requested. The evidence masks the value.

## Not reported (false-positive discipline)

- **Public by design:** the anon key, publishable keys (`sb_publishable_`), Firebase web config (`apiKey: "AIza…"`).
- Tokens that are not a working admin key: a signed-in user's, an expired one, one that does not decode.
- Text that names these keys, placeholders, and the CLI's sample token.
- The demo keys of Supabase's self-hosted setup (`iss` = `supabase-demo`): tutorials quote them.

## Ownership

Each credential has one owner, so nothing is reported twice and no hand-over is needed:

- **`baas_config`:** Supabase keys. No `js_secrets` or `repo_secrets` rule matches one (`TestBaaSKeysAreSingleOwner`).
- **`js_secrets`:** Firebase's admin credential (a service account's private key) and database URLs with a
  password. It reported them before this check existed and is already switched on
  (`TestBaaSLeavesOtherSecretsToJSSecrets`).

## Outside the declared scope

- Whether the project's tables or Firebase data are open to everyone: that means asking a server whose
  ownership is not proven. A possible later feature, behind a separate proof for the project.
- Scripts from other sites, pages other than the home page, source maps over 256 KiB.
- Other providers' admin keys (Appwrite, Nhost, PocketBase).

## Validation (Gate L)

Five `ks-baas-*` lab targets hold a key (in a script, inline, only in a source map, and one of each other
form) and four are look-alikes; every other lab target is a negative. All values are generated when the lab
starts. Independent oracle (CI header-truth): `test_corpus/oracles/baas`, written from the provider's
published formats, with its own tokeniser and PyJWT; `compare.py` fails unless its keys equal the
manifests'. Scorecard: `docs/accuracy/baas_config.md`.
