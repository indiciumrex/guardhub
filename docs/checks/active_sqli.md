# Check `active_sqli` — SQL injection, proven read-only

- **Code:** `apps/scanner/internal/activescan/` · tests: `activescan_test.go`, `idor_test.go`
- **i18n:** `checks.json` → `active_sqli` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0016); active (Phase 4B)
- **Finding key:** `sql_injection (high)`
- **Decision record:** [ADR-0008](../adr/0008-active-testing-safety.md)

## What it detects

A query parameter that reaches a SQL statement unescaped.

## How it works

Error-based: a lone quote (`sqli.quote`) produces a known database error that the
doubled quote (control) does not, and the unmodified page does not show either. Boolean-based:
a true condition after the parameter's own value (`3 AND 7=7` or `3' AND '7'='7` for a page
linked with `id=3`; `1` when the value is not a plain number or word, ADR-0008 §5) and its false
control (`7=8`, `'7'='8`) answer differently, the true one with HTTP 200 and like the original
page, in **three rounds**, each one a fresh request for the original page followed right away by
the true and the false condition. The difference must be the page's own row, not its own change:
either the false condition changes the status every round (and nothing else does), or, at one
status, the true/false difference is at least 3× the largest difference between answers that
should be equal (baseline/baseline, true/true, false/false, true/its baseline) and most of it is
the same words every round: words every baseline and true answer show and no false answer does,
or the reverse. A page whose content rotates on its own (news lists, "most read" blocks) shows
that change between its own baselines, so it is never reported; a round-2 failure ends the
point after 3 more requests. Only quotes and read-only
comparisons are sent: no UNION, no stacked statements, no writes, no delays.

For a value that is not a plain number, a lone double quote (`sqli.dquote`, control `gh""`) is
asked too, for strings a query writes between double quotes (SQLite, MySQL in its default mode);
its error is judged exactly like the single quote's. Where the double quote answered unlike the
single quote (another status; or other words, when neither answer writes the value back, since
`&quot;` and `&#39;` differ on any echoing page), the double-quoted boolean pair (`ada" AND "7"="7` / `"7"="8`) runs with the same
rules as the others. These cost filters only skip requests that could not show a difference.

## Not reported (false-positive discipline)

- an error that the control triggers too, or that the page shows anyway;
- true/false differences that do not repeat, or that are no larger than the page's own change
  between fresh baselines (each condition is sent three times, each after a fresh baseline).
  Owner-site scan 2026-12-13 (`sunizeka.net`, scan `34c8fc9e`): a paginated news list answered
  33,050–33,952 bytes to the unmodified page and 33,969 / 33,960 bytes to `sayfa=2 AND 7=7` /
  `7=8`; the earlier two-repeat rule reported it, this rule does not (test
  `TestSQLiBooleanIgnoresContentThatRotatesPerRequest`);
- time-based injection (never sent: it would slow the customer's database).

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
