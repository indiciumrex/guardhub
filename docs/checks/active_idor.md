# Check `active_idor` — one account reading another account's object

- **Code:** `apps/scanner/internal/activescan/` · tests: `activescan_test.go`, `idor_test.go`
- **i18n:** `checks.json` → `active_idor` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0016); active (Phase 4B)
- **Finding key:** `idor_cross_account_read (high)`
- **Decision record:** [ADR-0008](../adr/0008-active-testing-safety.md)

## What it detects

A page naming an object by id (parameter or numeric/UUID path segment) that a second account can read.

## How it works

Needs two consented test accounts the customer creates (session cookie + a marker
unique to each account, e.g. its e-mail address). Pages are discovered as account A; an
object page showing A's marker is requested anonymously and as account B. A finding needs B
to get HTTP 200 with A's marker and essentially A's content (word-set similarity >= 0.95,
both markers removed) while the anonymous request does not see A's marker. Only unmodified
GETs are sent; session cookies never reach the request log.

## Not reported (false-positive discipline)

- public objects (the anonymous request sees A's marker);
- objects that already name B on A's own view (shared between them);
- anything when fewer than two valid sessions were given.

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

ZAP has no IDOR rule, so IDOR / BOLA has its own independent oracle
(`test_corpus/oracles/idor`): it takes every object URL of account A from the lab's design data
(`objects.tsv`, not the scanner's discovery), GETs it as A, as B and anonymously, and classifies it
with plain marker rules (A's object; shared if A's own view names B; public if the anonymous
request shows A's marker; cross-account if B gets HTTP 200 with A's marker). `compare_idor.py`
fails the run unless its cross-account reads are exactly the manifests' expectations.

Not offered: an "unauthenticated object read" finding (A's marker served without a session). The
lab's own truth shows why: a deliberately public document that names its author is the same
observation, so it cannot be told from missing authentication without guessing.
