# Check `http_hardening` — browser policies: CORS, CSP quality, framing, referrer (retired: merged into `header_quality`)

> **Retired (migration 0068, check-ids.json `"retired_into": "header_quality"`).** These tests now
> run inside [`header_quality`](header_quality.md), unchanged: the same Origin GETs, verdicts,
> finding keys and severities, and the same fingerprints (`"fingerprint_as"`), so a known finding
> is not reported as new and its triage is kept. The `http_hardening` id stays in the catalogue for
> good, so past scans keep rendering; it is never registered in the scanner, never selected for a
> scan and cannot be switched on again (`module_retired`). header_quality moved to the free plan
> with it (founder decision 2026-12-29), so free users keep these tests. What follows describes the
> tests as they still run.

- **Code:** `apps/scanner/internal/checks/http_hardening.go`, `http_hardening_more.go`, `csp.go` · tests: `http_hardening_test.go`, `http_hardening_more_test.go`
- **Category:** hardening · **i18n:** `checks.json` → `http_hardening` · **Module:** ships disabled (migration 0005); enabling requires the accuracy gate
- **Accuracy:** [`docs/accuracy/http_hardening.md`](../accuracy/http_hardening.md) · **Decision record:** [ADR-0004](../adr/0004-phase2-reimplementation-and-accuracy-gate.md)

Whether the policies that tell browsers how to treat the site actually protect it.
`security_headers` reports policies that are **missing**; this check reports policies that are
**present but ineffective**, plus CORS. Each problem is reported by one check only.

## What it detects

| Finding key | Severity | Params | Trigger |
|---|---|---|---|
| `cors_any_origin_with_credentials` | high | `origin` | `Origin: https://guardhub-cors-check.invalid` is echoed in `Access-Control-Allow-Origin` **and** `Access-Control-Allow-Credentials: true` |
| `cors_null_origin_with_credentials` | medium | – | `Origin: null` gets `Access-Control-Allow-Origin: null` + credentials (only checked when the previous one is not found) |
| `cors_lookalike_origin_with_credentials` | high | `origin` | a look-alike origin that only **starts** with the site's name (`https://<host>.guardhub-cors-check.invalid`) or only **ends** with it (`https://guardhub-cors-check<host>`) is echoed with credentials: a prefix/suffix allow-list match anyone can pass by registering a domain |
| `cors_subdomain_with_credentials` | low | `origin` | any subdomain (`https://guardhub-cors-check.<host>`) is echoed with credentials (not reported when a look-alike is) |
| `cors_http_origin_with_credentials` | low | `origin` | on an https site, the site's own name over plain HTTP (`http://<host>`) is echoed with credentials (not reported when a look-alike is) |
| `csp_ineffective` | low | `reasons` (CSP syntax, e.g. `script-src 'unsafe-inline'`) | every enforced policy (header or `<meta>`) lets injected scripts run |
| `xfo_ineffective` | low | `value` | `X-Frame-Options` is present but, as the HTML standard processes it, does not stop framing (e.g. `ALLOW-FROM`, `ALLOWALL`), and no header CSP sets `frame-ancestors` |
| `referrer_policy_unsafe_url` | low | – | the policy in force is `unsafe-url`: the last recognised `Referrer-Policy` token, unless a `<meta name="referrer">` in the page replaces it |

**Severities:**
- **CORS with credentials is high:** any website can read logged-in responses. A look-alike match
  is just as bad: anyone can register `example.com.attacker.net` or `attackerexample.com`.
- **Subdomain and http:// trust is low:** exploiting it needs a second flaw first (a subdomain
  takeover or XSS on any subdomain; a network attacker on plain HTTP).
- **`csp_ineffective` is low:** without a CSP at all (`security_headers`' `csp_missing`, medium) the
  page has no script protection; a weak CSP still provides other protections such as
  frame-ancestors.

## How it decides (CSP Level 3 semantics)

- **Scripts follow `script-src`, else `default-src`.** With neither, scripts are unrestricted.
- **A nonce, a hash or `'strict-dynamic'` neutralises `'unsafe-inline'`** (browsers ignore it then,
  CSP3 "does a source list allow all inline behavior"), and **`'strict-dynamic'` neutralises host and
  scheme sources** (`https:`, `*`). The backwards-
  compatible strict policy Google recommends is therefore *not* reported. The engine this check
  replaces flagged it, because it substring-matched the whole policy.
- **Only `*`, `http:`, `https:`, `http://*`, `https://*` and `data:` count as "anywhere".** `*.cdn.example.com` is a host
  source, and `report-uri http://…` is not a script source.
- **Several enforced policies (several headers, or a header plus `<meta>`) all apply.** Scripts are
  stopped if any one of them stops them, so the check reports only when all are weak.
  Report-Only policies are not enforced and are ignored.
- **Not reported:**
  - `'unsafe-eval'` alone: common in frameworks, and it needs a separate injection sink.
  - A missing `object-src`: browsers no longer run plugins.
- **CORS:**
  - `*` never counts, because browsers refuse credentials with a wildcard; public APIs legitimately
    use it.
  - Reflection without credentials exposes only public data, so it is not reported.
  - Only the home page is tested (declared scope).
  - **Allow-list probes** run only when the home page does not trust every origin. The look-alikes
    come first: a prefix or suffix match also lets subdomains and `http://` through, so one finding
    is enough. Otherwise subdomains and `http://` are reported separately. A non-default port stays
    in the origin, except in the "starts with" look-alike (a real origin cannot carry a port in the
    middle of its host).
- **X-Frame-Options (HTML standard):** values are split on commas, trimmed, lowercased and
  deduplicated. A repeated `SAMEORIGIN` (a proxy and the app both send it) is one value and
  protects. Several different values that include `deny`, `sameorigin` or `allowall` block framing.
  Otherwise a single value protects only if it is `deny` or `sameorigin`.
- **Referrer:** a valid `<meta name="referrer">` in the page replaces the header's policy (legacy
  `never`, `default`, `always` and `origin-when-crossorigin` are mapped as the HTML standard maps them).
  The last valid one in document order wins; the first 64 KiB of the page are read.
- **Document checks only apply to HTML documents** (not redirects to another host, empty 404s or
  JSON).

## Requests sent

1. The cached `GET /` (shared with the other checks).
2. `GET /` with `Origin: https://guardhub-cors-check.invalid`. `.invalid` is a reserved TLD that
   never resolves.
3. Only if 2 found nothing: `GET /` with `Origin: null`, then the allow-list probes:
   `Origin: https://<host>.guardhub-cors-check.invalid`, `Origin: https://guardhub-cors-check<host>`
   (the second only if the first is not trusted), `Origin: https://guardhub-cors-check.<host>` and,
   for https sites, `Origin: http://<host>`.

At most 7 GETs, uncached for the Origin variants. The look-alike origins are only header values:
they are never resolved or contacted. **No cookies are sent, nothing is submitted,
and no method other than GET is used.**

## Deliberately not checked

- **"Allowed HTTP methods".** Proving that PUT, DELETE or TRACE works means sending them, which
  §9.2 forbids. An `Allow`/OPTIONS answer alone is unreliable: frameworks advertise generically,
  and single-page apps answer 200 to everything. The engine this replaces actually sent PUT,
  DELETE, TRACE, a `DEBUG stop-debug` and a POST to `/forgot-password`.
- **Host-header and cache-poisoning probes.** They can poison a shared cache: not passive.
- **Cache-Control on login pages.** A login page holds no user data until someone logs in, and
  the case that matters (a response that sets a session cookie while telling shared caches to
  store it) is `header_quality`'s `cookie_response_cacheable`. Checking pages behind a login would
  mean logging in.
- **Allow-lists on paths other than the home page**, and CORS preflight (OPTIONS): out of the
  declared GET-only scope.

## Ground truth

The headers oracle (`test_corpus/oracles/headers/`, `hard_keys`) decides every key without the
scanner's code:

| Key | Oracle |
|---|---|
| `cors_*` | its own GETs with its own Origin values (label `guardhub-oracle`, not the scanner's), in the same order |
| `csp_ineffective` | Google's CSP Evaluator on each enforced policy: CSP3 effective policy, then `checkScriptUnsafeInline`, `checkPlainUrlSchemes`, `checkWildcards` on the effective script directive, or `checkMissingScriptSrcDirective` |
| `xfo_ineffective` | the HTML standard's X-Frame-Options processing, written in the oracle from the standard, with `frame-ancestors` read by CSP Evaluator's parser |
| `referrer_policy_unsafe_url` | Mozilla Observatory's referrer-policy test on the headers, then `<meta name="referrer">` read with parse5 |

Lab targets (`nginx/hhs.conf`): `hh-corssuffix`, `hh-corsprefix`, `hh-corssub`, `hh-corshttp`,
`hh-xfoallowall`, `hh-cspwild` and `hh-refmetabad` are positives; `hh-corsexact` (an exact list),
`hh-xfodup` (SAMEORIGIN twice), `hh-xfoconflict` (DENY and ALLOW-FROM), `hh-sdinline`
(`'strict-dynamic' 'unsafe-inline'` without a nonce) and `hh-refmeta` (header unsafe-url replaced
by a meta no-referrer) are look-alike negatives.

## Evidence

Kind `http_header`, location = the URL. The payload is the relevant response headers (and, for
CORS, the Origin we sent). Cookie values are never included.

## False-positive risks

- **CORS that is deliberately open for a public, unauthenticated API but still sends credentials.**
  That is still dangerous whenever the same host also uses cookies, so it is reported.
- **A CSP enforced by a CDN on some paths only.** The check reads the home page.
