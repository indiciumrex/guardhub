# Check `header_quality` — what the browser-policy headers actually allow

- **Code:** `apps/scanner/internal/checks/header_quality.go` and `header_quality_more.go` (CSP parsing shared with `http_hardening`, `csp.go`) · tests: `header_quality_test.go`, `header_quality_more_test.go`
- **i18n:** `checks.json` → `header_quality` (en, tr; the other locales are queued, §7.5)
- **Module:** ships disabled (migration 0009)
- **Accuracy:** [`docs/accuracy/header_quality.md`](../accuracy/header_quality.md) · **Decision record:** [ADR-0007](../adr/0007-phase4a-depth-methodology.md)

## What it detects

Passive: it reads the cached GET of the home page. When that page's policy uses a script nonce, it
makes one more plain GET of the same URL to see whether the nonce changes (`csp_nonce_reused`).

| Finding key | Severity | When |
|---|---|---|
| `csp_unsafe_eval` | low | every enforced policy with a script directive allows `'unsafe-eval'` in it (`script-src`, else `default-src`) |
| `csp_base_uri_missing` | low | a policy uses script nonces (or hashes with `'strict-dynamic'`), and no policy sets `base-uri` |
| `csp_object_src_unrestricted` | info | no policy restricts `object-src`. It counts as unrestricted when absent, or when only a `default-src` with a broad source (`*`, `http:`, `https:`, `ftp:`, `http(s)://*`) applies |
| `csp_nonce_reused` | low | the effective script directive (`script-src`, else `default-src`) carries the same nonce in two consecutive answers. A fixed nonce is known to anyone who reads the page once, so an injected `<script>` can carry it |
| `csp_nonce_short` | info | a nonce in any directive is shorter than 8 characters |
| `csp_strict_dynamic_without_nonce` | info | the effective script directive has `'strict-dynamic'` and no nonce or hash. CSP3 browsers then block every script the page names, and older ones fall back to the host list |
| `permissions_policy_missing` | info | an HTML page without `Permissions-Policy` |
| `coop_missing` | info | an HTML page without `Cross-Origin-Opener-Policy` |
| `coop_invalid` | info | COOP is sent, but its value (before any `;report-to` parameter) is not `unsafe-none`, `same-origin-allow-popups`, `same-origin` or `noopener-allow-popups`. Browsers then apply `unsafe-none` |
| `corp_invalid` | info | `Cross-Origin-Resource-Policy` is sent, but it is not `same-origin`, `same-site` or `cross-origin`. Browsers then ignore it |
| `cookie_response_cacheable` | medium | the response sets a cookie and its `Cache-Control` explicitly allows shared caching: `public`, a positive `s-maxage`/`max-age`, and no `private`/`no-store`/`no-cache` |

**CSP sources:** the header, plus `<meta http-equiv>` in the first 64 KiB of the page.
Report-Only policies are ignored, because browsers do not enforce them.

**Severity (ADR-0007 rubric):**

- **low** for `unsafe-eval`, a missing `base-uri` and a reused nonce: each needs an injection bug first.
- **info** for `object-src`, Permissions-Policy, COOP, a short nonce, `'strict-dynamic'` alone and
  invalid COOP/CORP values: browsers no longer run plugins, a short nonce still changes per
  response, `'strict-dynamic'` alone breaks scripts rather than allowing them, and the rest is
  best practice.
- **medium** for a cacheable cookie response. One visitor's cookie served to others is a session
  leak, but it needs a shared cache configured to store it.

## Merged: CORS, CSP effectiveness, framing, referrer (formerly `http_hardening`)

header_quality also runs the former `http_hardening` tests (migration 0068), unchanged and with
their original fingerprints: CORS with credentials for any, `null`, look-alike, subdomain and
plain-HTTP origins (`cors_*`), a CSP that does not stop injected scripts (`csp_ineffective`), an
X-Frame-Options value browsers ignore (`xfo_ineffective`) and `Referrer-Policy: unsafe-url`
(`referrer_policy_unsafe_url`). See [`http_hardening.md`](http_hardening.md) for how each is decided.
The check is on the free plan.

## Not reported here (other checks own it)

| Finding | Reported by |
|---|---|
| No CSP at all | `security_headers` (`csp_missing`) |
| Framing protection when no header is set | `security_headers` (`clickjacking_unprotected`) |
| nosniff | `security_headers` |
| Cookie flags | `security_headers` (`cookie_flags_missing`) |

## Deliberate limits

- **Non-HTML answers:** an API answer, an empty 404 or a redirect to another host get no
  document findings.
- **No Cache-Control:** a response without `Cache-Control` is not reported as cacheable. CDNs do
  not cache `Set-Cookie` responses by default.
- **`'unsafe-eval'` in `style-src`:** Observatory also flags it there. This check does not,
  because it has no effect.
- **Nonce reuse:** only script nonces count (a fixed `style-src` nonce is not reported). Nothing is
  reported when the second answer is not the same HTML page (a redirect, an error, another type).
  A CDN that caches the page with its nonce *is* reported: every visitor then gets the same nonce.
- **Case:** COOP and CORP values are compared without regard to case, as Observatory reads CORP.
- **Repeated headers:** two COOP headers are read as browsers read them, one comma-joined value that
  no longer parses (`cw-joomla`: nginx and Joomla both send `same-origin`), so `coop_invalid` is reported.
  CORP is read from its first header, as Observatory reads it, so a repeated CORP is not reported.
  `Same-Origin` is therefore not reported, even though browsers compare CORP byte for byte.
- **`'strict-dynamic'` alone:** any `'nonce-…'` or `'sha…-'` source counts as present, even one with
  an unusual charset that CSP Evaluator would not count.
- **Not reported at all:** a missing CORP or COEP. Cross-origin isolation is only needed by pages
  that use `SharedArrayBuffer`-class features, so its absence on ordinary sites would be noise.
  Hashes are static by design, so "hash reuse" is not a weakness.

## Ground truth (validation lab)

**Independent tools, run inside the lab against every site target**
(`test_corpus/oracles/headers/`, versions locked in its `package-lock.json`):

| Key | Truth source |
|---|---|
| `csp_unsafe_eval`, `csp_object_src_unrestricted` | Mozilla's HTTP Observatory scanner `@mdn/mdn-http-observatory` 1.4.8 (`policy.unsafeEval`, `policy.unsafeObjects`) |
| `csp_base_uri_missing` | Google's CSP Evaluator `csp_evaluator` 1.1.8 (`checkMultipleMissingBaseUriDirective`) |
| `csp_nonce_short` | CSP Evaluator `checkNonceLength` (its `NONCE_LENGTH` findings) |
| `csp_strict_dynamic_without_nonce` | CSP Evaluator `checkStrictDynamicNotStandalone` |
| `csp_nonce_reused` | the oracle fetches the page twice itself and compares the nonces CSP Evaluator's parser finds in each answer's effective `script-src` |
| `corp_invalid` | Observatory's `cross-origin-resource-policy` test (`corp-header-invalid`) |
| `coop_invalid` | the COOP header fetched by the oracle, against the HTML standard's four values |
| `permissions_policy_missing`, `coop_missing`, `cookie_response_cacheable` | the headers fetched by the oracle (RFC 9111 directives) |

**Lab targets** (`hq-*`, `nginx/hq.conf`): each is `clean.lab.test` with one difference.

| Kind | Targets |
|---|---|
| Positives | `hq-eval`, `hq-nonce`, `hq-object`, `hq-noperm` (two keys), `hq-cache`, `hq-noncereuse`, `hq-nonceshort`, `hq-sdalone`, `hq-coopbad`, `hq-corpbad` |
| Look-alike negatives | `hq-wasm` (`'wasm-unsafe-eval'`), `hq-private` (`private, max-age`), `hq-isook` (COOP with `report-to`, CORP `cross-origin`), and `hq-nonce`, `hq-tt`, `hq-ttmiss`, `hh-csp-strict` for nonce reuse (nginx's `$request_id`, new on every request) |

The js_secrets targets `ks-inline`, `ks-public` and `ks-baas-inline` send a fixed 7-character
nonce (`ghlab7x`), so they are positives for `csp_nonce_reused` and `csp_nonce_short` too.

The hardened references (`clean`, `tls-*`, `td-*`, `hh-*`, DNS web) send Permissions-Policy and
COOP. The third-party apps (Juice Shop, DVWA, WordPress, …) are scored as they ship.

**Measured 2026-11-22** on the 47 site targets served by `clean`, `hq`, `hh`, `td` and
`dns-web`: 6 TP, 0 FP, 0 FN, 0 errors (scorecard in `docs/accuracy/header_quality.md`). The
oracle agreed with the lab design on every target. `td-sha1` (SHA-1 certificate, refused by
Node) was read with certificate checks relaxed: no keys. CI's `header-truth` job
(`test_corpus/oracles/headers/run.sh`) re-runs the oracle on every site target on each push,
the third-party apps one at a time, and fails when a manifest disagrees with it or a target
cannot be read (`compare.py`).
