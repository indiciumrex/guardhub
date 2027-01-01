# Check `active_cors` — credentialed cross-origin access for a foreign or null origin

- **Code:** `apps/scanner/internal/activescan/` · tests: `activescan_test.go`, `idor_test.go`
- **i18n:** `checks.json` → `active_cors` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0016); active (Phase 4B)
- **Finding key:** `cors_origin_reflected (high)`
- **Decision record:** [ADR-0008](../adr/0008-active-testing-safety.md)

## What it detects

A discovered endpoint that grants a foreign origin a read with the visitor's cookies
(`Access-Control-Allow-Origin` equal to the Origin sent, `Access-Control-Allow-Credentials: true`):

- `cors_origin_reflected` (high): any origin, or `null`;
- `cors_lookalike_origin_reflected` (high): a lax allow-list that only checks the start or the end
  of the Origin, so a look-alike name anyone can register is trusted;
- `cors_subdomain_origin_reflected` (low): a lax allow-list that trusts every subdomain (one weak
  or taken-over subdomain then reads the endpoint).

## How it works

Every discovered page other than `/` (which `http_hardening` covers on the home page), including endpoints that
answer 401 or 403 to the anonymous scan (an API behind a login still sends its CORS headers), is
requested with
`Origin: https://gh-canary.invalid` and `Origin: null`, until three findings are reported in one
scan. The first six endpoints that trust neither, and whose answers show a per-origin decision
(`Vary: Origin`, or an `Access-Control-Allow-Credentials` header: a dynamic allow-list needs
`Vary: Origin` for caches to keep its answers apart, and Express `cors` and Spring send it), are
also asked, in this order, with Origins built from the request's own host (`{scheme}`, `{site}`, `{siteport}` in the payload catalogue):

| Payload | Origin for `https://shop.example` | A credentialed grant means |
|---|---|---|
| `cors.prefix.origin` | `https://shop.example.gh-canary.invalid` | the allow-list checks only the start |
| `cors.suffix.origin` | `https://ghcanaryshop.example` | the allow-list checks only the end |
| `cors.subdomain.origin` | `https://gh-canary.shop.example` | every subdomain is trusted |

A look-alike grant ends that endpoint (it also covers subdomains); at most 5 requests per
endpoint, 3 + 30 at most per scan, inside the 100-request module cap. These Origins are only
request headers: nothing is resolved, contacted or registered, and the payload review
(`payloads_test.go`, `corsSiteHosts`) admits exactly these three host shapes for active_cors Origin
headers only. A lax allow-list that sends neither header is not probed (a recall limit, never a false
positive: it keeps these probes off ordinary pages and inside the scan budget). Not in this
version: the site's own name over plain `http://` (the lab has no TLS
active target to measure it).

## Not reported (false-positive discipline)

- `Access-Control-Allow-Origin: *` (browsers never send credentials with it);
- an exact allow-list (one named subdomain, the site's own origin): none of the probe Origins is on it;
- an echoed origin without `Access-Control-Allow-Credentials: true`;
- `Access-Control-Allow-Credentials` with any value other than exactly `true` (`True`, `TRUE`):
  the Fetch standard's CORS check compares it byte for byte, so browsers refuse the read.

## Safety (every active check, ADR-0008)

- **Off everywhere** until the founder's checkpoint (ADR-0008 §8): the scanner refuses
  `active_scan` jobs unless `SCANNER_ACTIVE_ENABLED=true`, and the admin refuses to switch an
  active module on unless `ACTIVE_TESTING_APPROVED` is set (migration 0016 registers it disabled).
- **Scope:** exactly the verified origin, ownership proven again at the start of every scan
  (trusted domains included) and a recorded consent (`active_consents`); excluded paths honoured.
- **Fences** (`internal/active`): kill switch (`gh:active:kill[:scan]`, fail-closed), 1 request/s,
  300 requests per scan and 100 per module, circuit breaker (3x 5xx, 3x baseline latency, long
  Retry-After), GET only, at most 3 same-origin redirects, every request in the append-only
  `active_request_log`.
- **Payloads** come only from the reviewed catalogue (`internal/active/payloads.go`); its test
  rejects data-changing SQL, delays, self-executing markup, internal addresses and long values.
- **Discovery** (`internal/activescan/discover.go`) follows same-origin links and GET forms from
  `/`; it never requests logout/state-changing links (delete, pay, reset, ...), never submits a GET
  form with a password field or a change-naming submit, and skips static files.

## Validation (Gate M)

`test_corpus/active/run.sh`: `scanner activelab` (the production path) on DVWA, Juice Shop,
WebGoat and passive lab targets as false-positive controls; ground truth in
`test_corpus/active/manifests`, confirmed by OWASP ZAP 2.17.0 (pinned by digest,
`test_corpus/oracles/zap`). Scorecards: `docs/accuracy-active/`.
