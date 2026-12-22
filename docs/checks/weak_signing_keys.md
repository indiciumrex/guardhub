# Check `weak_signing_keys` — cookies signed with a key anyone can look up

- **Code:** `apps/scanner/internal/checks/weak_signing_keys.go` · tests: `weak_signing_keys_test.go`
- **i18n:** `checks.json` → `weak_signing_keys` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0058, starter plan); passive, verified sites only (not on the observe-only list)

## What it detects

| Finding key | Severity | Cookie | What the known key allows |
|---|---|---|---|
| `jwt_key_known` | high | a JWT signed with HS256, HS384 or HS512 | writing a valid token |
| `session_key_known` | high | Flask, Django `signed_cookies`, Express cookie-session and Koa sessions, Rack 2 `Rack::Session::Cookie` (Sinatra, Rails 3's cookie store) | writing a valid session: the content is in the cookie |
| `session_id_key_known` | low | express-session, cookie-parser | not a way in by itself: the session id is still random |

## How it works (GET only)

1. The cookies set by the home page (the request every check shares).
2. The cookies set by the login page, if the home page links to one on the same origin: at most one request
   of its own. Login addresses are never guessed.
3. For every cookie in one of these formats, the scanner computes the signature each known key would give
   and compares. This happens on our side: no token is forged, no cookie is sent to the site, no login is tried.

The known keys (`knownSigningKeys`) are the examples in the frameworks' own documentation, the documented
defaults of a few products built on them, and common placeholders. The evidence says where the key is published, not the key, and masks the cookie.

## Not reported (false-positive discipline)

A finding needs a full HMAC of 160 bits or more to match, so it cannot be a coincidence (a Rack cookie's is a
40-digit hex HMAC-SHA1 over its base64 data). Never reported:

- tokens in page text: tutorials print tokens signed with example keys;
- signed values that are not sessions (Django's `signing.dumps` with another salt);
- tokens signed with a public-key algorithm, and unsigned ones.

## Outside the declared scope

- Keys not on the list: no finding does **not** mean the key is strong.
- Rails 4 and later (derived keys, encrypted cookies), Laravel, ASP.NET ViewState, JSF and the other formats
  badsecrets covers; encrypted cookies. Laravel's MAC is planned next, with an oracle built on Laravel's own
  encrypter (badsecrets' Laravel list shares no key with this check's list, so it cannot confirm a lab positive).
- Cookies set only after signing in, on other pages, by scripts, or by a redirect on the way to the page.

## Validation (Gate L)

The `wk-*` lab targets (`test_corpus/nginx/wk.conf`) are real Flask, Django, PyJWT, Express and Rack 2.2 sites
(`wk-rack`: Rack's documented example secret, positive; `wk-racksafe`: a random secret, negative); every
other lab target is a negative. Independent oracle (CI header-truth): `test_corpus/oracles/signing` judges
the same cookies with [badsecrets](https://github.com/blacklanternsecurity/badsecrets), its own key list and
the frameworks' own code (Rack cookies through its `rack2` verifier, after unescaping the cookie as a browser keeps
it); `compare.py` fails unless its keys equal the manifests'. badsecrets is AGPL-3.0: it
runs only as a separate lab tool, and none of its code or lists is copied here. Scorecard:
`docs/accuracy/weak_signing_keys.md`.
