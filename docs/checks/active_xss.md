# Check `active_xss` — reflected cross-site scripting, proven with an inert marker

- **Code:** `apps/scanner/internal/activescan/` · tests: `activescan_test.go`, `idor_test.go`
- **i18n:** `checks.json` → `active_xss` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0016); active (Phase 4B)
- **Finding key:** `reflected_xss (medium)`
- **Decision record:** [ADR-0008](../adr/0008-active-testing-safety.md)

## What it detects

A query parameter whose value comes back as HTML elements or attributes, not text.

## How it works

Each discovered parameter gets up to three catalogue markers (`xss.marker.tag`: an unknown
`<ghx7>` element; `xss.marker.attr` and `xss.marker.attr1`: break-outs of a double- and a
single-quoted attribute). Two more follow (B5 detection depth), each only where an earlier
marker came back in the one place it can work: `xss.marker.unq`, a space and an inert `data-`
attribute, where a marker was written as an unquoted attribute value; and `xss.marker.rawtext`,
closing tags only (`-->`, `</script>`, `</textarea>`, `</title>`, `</style>`) followed by the same
inert element, where `<ghx7 data-gh=1>` came back unencoded yet built no element (inside a
comment, a script, a textarea, the title or a style element). The
response is parsed with the same HTML tokenizer browsers follow (`golang.org/x/net/html`); a
finding needs the marker to appear as a real element or attribute, so a reflection that cannot
end the place it is written in is never reported. Markers have no script, no event handler and
no URL.

## Not reported (false-positive discipline)

- the marker reflected as text or HTML-encoded;
- a reflection inside a comment, script, textarea, title or style that cannot end it (encoded, or a
  JSON-escaped script string): the HTML parser keeps it as text;
- a break-out inside a script string that does not leave the script element (`';x=1;'`): proving it
  needs a JavaScript parser, and a guess would be noise;
- non-HTML responses;
- DOM-only XSS (nothing reflected by the server) and POST forms (outside the declared scope).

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
