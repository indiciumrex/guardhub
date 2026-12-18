# Check `active_crlf` — CRLF / HTTP response header injection, proven with one inert header

- **Code:** `apps/scanner/internal/activescan/crlf.go` · tests: `crlf_test.go`, `internal/active/payloads_test.go` (`TestCRLFPayloadsAddOneInertHeader`), `internal/active/active_test.go` (NoFollow)
- **i18n:** `checks.json` → `active_crlf` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0054, pro plan); active (ADR-0008)
- **Finding key:** `header_injection (medium)`, CWE-113 / CWE-93
- **Decision record:** [ADR-0008](../adr/0008-active-testing-safety.md)

## What it detects

A query parameter written into a response header — a redirect's `Location`, a cookie value, a
download's file name, a custom header — without removing line breaks, so the value can start a
header of its own (and, for an attacker, set cookies, change redirects, switch off security headers
or split the response).

## How it works

Two payloads, each a word, one line break and GuardHub's one inert header:

| ID | Value (as sent, URL-encoded in the query) | Control |
|---|---|---|
| `crlf.crlf` | `gh7q` CR LF `X-Guardhub-Crlf: gh7c1` | `gh7q X-Guardhub-Crlf: gh7c1` |
| `crlf.lf` | `gh7q` LF `X-Guardhub-Crlf: gh7c1` (filters that remove only CR LF pairs) | the same control |

A finding needs `X-Guardhub-Crlf: gh7c1` as a response header of its own in the answer to the
payload (its value the mark, alone or followed by the rest of the line the application was
writing, such as `gh7c1; Path=/` from a cookie), and not in the answer to the control: an echo of the text into one header, or a site that
always sends such a header, cannot match. Requests are never redirected (`active.NoFollow`): the
first answer's own headers are the evidence. One request per parameter, a second only on a hit.

## Not reported (false-positive discipline)

- the text echoed in the body or inside one header value (no new header);
- a site that always sends the header (the control has it too);
- line breaks that a framework turns into spaces, encodes or refuses;
- POST-only parameters and request headers (GET query parameters only, ADR-0008 §4).

## Safety (every active check, ADR-0008)

One break, never an empty line: no second response and no body are injected. The one header has no
meaning to browsers, proxies or caches; nothing like `Set-Cookie`, `Location` or `Cache-Control` is
ever sent (`TestCRLFPayloadsAddOneInertHeader` refuses those shapes). The payload is in the request
URL, so a shared cache can only key the answer to that probe URL. Off everywhere until the founder's
checkpoint; exactly the verified origin with ownership re-proven per scan and a recorded consent;
kill switch, 1 request/s, per-scan and per-module budgets, circuit breaker, GET only, append-only
request log; payloads only from the reviewed catalogue. Not offered to customers even when switched
on (`NEEDS_CONSOLIDATED_TERMS`) until the consolidated terms update names header injection.

## Validation (Gate M)

`test_corpus/active/run.sh` on the purpose-built `av-crlf` site (Location, Set-Cookie and
Content-Disposition built from a parameter, one through a filter that removes only CR LF pairs, next
to a CR/LF-removing redirect, a percent-encoded cookie, a 400 on control characters and a body-only
echo) and every other lab target as a false-positive control (except `av-sqli2` and `av-xss2`, whose
300-request scan budget the proven checks spend first); confirmed by OWASP ZAP's CRLF
Injection rule (40003). Scorecards: `docs/accuracy-active/`.
