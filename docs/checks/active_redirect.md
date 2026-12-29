# Check `active_redirect` — open redirect to an unreachable canary host

- **Code:** `apps/scanner/internal/activescan/` · tests: `activescan_test.go`, `idor_test.go`, `redirect_deep_test.go`
- **i18n:** `checks.json` → `active_redirect` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0016); active (Phase 4B)
- **Finding key:** `open_redirect (medium)`
- **Decision record:** [ADR-0008](../adr/0008-active-testing-safety.md)

## What it detects

A parameter that sends the browser to any absolute or protocol-relative URL.

## How it works

The parameter gets `https://gh-canary.invalid/` or `//gh-canary.invalid/`
(`.invalid` never resolves). A finding needs the answer to send the browser to that host, in one
of these ways:

- a `Location` header (a 3xx that is never followed), or a `Refresh` header;
- a `<meta http-equiv="refresh" content="…; url=…">` tag in an HTML page (HTML comments are
  removed first; the attribute's entities are decoded as a browser would);
- an inline script that assigns the canary URL **as a literal** to the page's location:
  `location = "…"`, `location.href = "…"`, `location.replace("…")` or `location.assign("…")`,
  bare or on `window`, `document`, `top`, `self` or `parent`. JS string escapes (`\/`, `\xHH`,
  `\uHHHH`) are undone first. A script with `src` is skipped (the browser ignores its inline text).

**Unlinked return-to parameters.** A discovered page whose last path segment names a sign-in or
hand-off page (`login`, `signin`, `auth`, `sso`, `oauth`, `callback`, `redirect`, `go`, `out`,
`exit`, `continue`, `return`, …) is also tried with the return-to names such pages commonly read
without linking them: `next`, `url`, `redirect`, `redirect_uri`, `returnUrl`, `return_to`,
`continue`, `dest`. Only the absolute canary is sent, on at most 3 such pages per scan, and the
page stops at the first name that redirects. These are the page's own URL with one more parameter.
Discovery never returns logout and other state-changing pages, so they are never tried.

## Not reported (false-positive discipline)

- redirects to the site itself or to an allow-listed host;
- the canary only echoed in the page body, or held in a script variable that is not assigned to
  the location as a literal (the page may check it first);
- another object's `location` field (`cfg.location = "…"`), a comparison (`location.href === "…"`),
  a refresh inside an HTML comment, or the inline text of a `<script src>`;
- a page that is not a sign-in or hand-off page is never tried with guessed names (recall limit:
  an unlinked return-to parameter on such a page is missed).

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

`test_corpus/active/run.sh`: `scanner activelab` (the production path) on the purpose-built
`av-redirect` sites (`av-redirect4`: meta refresh, `window.location.href`, `location.replace()` and an
unlinked `?continue=` on a sign-in page, next to five look-alikes), DVWA, Juice Shop,
WebGoat and passive lab targets as false-positive controls; ground truth in
`test_corpus/active/manifests`, confirmed by OWASP ZAP 2.17.0 (pinned by digest,
`test_corpus/oracles/zap`). Scorecards: `docs/accuracy-active/`.
