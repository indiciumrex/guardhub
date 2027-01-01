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

**JSON API reach.** A single-page app's object URLs are rarely in its HTML: its script names
the API's entry points (`"/api/v1/invoices"`), and the API's own responses name the objects
(`"href": "/api/v1/invoices/7101"`, an absolute `url`, JSON:API `links.self`, a query link). The
crawl as account A (and only that crawl; the discovery the other active checks share is
unchanged) therefore also follows same-origin URLs that a JSON response spells out as a whole
string value, at the same depth and page limits as HTML links (at most 32 per response). It
never builds a URL itself:

- member names are never followed, only values;
- a route template (`/invoices/{id}`, `/invoices/:id`, `` `/invoices/${id}` ``) never matches,
  and no id is filled in, incremented or taken from one object to another;
- every URL still passes the same-origin, static-file and state-changing-link rules
  (`cancel`, `delete`, `pay`, ... are never requested) and every active.Client fence.

The JSON object is then judged exactly like an HTML page (marker, anonymous request,
similarity).

**Lists filtered by an owner id (BOLA).** A list endpoint whose URL carries the owner's id is
tried like an object: `/users/2001/orders` (numeric path segment), `?user_id=2001`, and the bare
owner filters `user`, `owner`, `account`, `customer`, `member`, `tenant`, `org`, `organization`
with an id-like value. The id is always one the app itself put in A's own URL (A's view shows A's
marker and not B's); none is guessed or swapped. It is reported when B, asking for that same URL,
gets A's list (A's marker, ≥ 0.95 similar), and the anonymous request does not. The request is
the same unmodified GET as for an object, so no new request shape is sent.

A list in which both accounts see each other (a team or member directory) is **not** reported,
even if it leaks: without knowing that the two test accounts share nothing, a shared list cannot be
told from a leaking one (founder decision 2026-12-29: only provable owner mismatches).

## Not reported (false-positive discipline)

- public objects (the anonymous request sees A's marker);
- objects and lists that already name B on A's own view (shared between them, e.g. a team list);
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

ZAP's active scan has no IDOR rule, so IDOR / BOLA has its own independent oracle
(`test_corpus/oracles/idor`): it takes every object URL of account A from the lab's design data
(`objects.tsv`, not the scanner's discovery), GETs it as A, as B and anonymously, and classifies it
with plain marker rules (A's object; shared if A's own view names B; public if the anonymous
request shows A's marker; cross-account if B gets HTTP 200 with A's marker). `compare_idor.py`
fails the run unless its cross-account reads are exactly the manifests' expectations.

A second oracle is ZAP's own access-control test: the pinned Access Control add-on
(`accessControl-alpha-13` with `commonlib` 1.45.0, both sha256-pinned in `run.sh`), run in a fresh
ZAP per IDOR site by `test_corpus/oracles/zap/oracle_zap_acl.py`. ZAP GETs each object URL of A
once as A, learns B's session from one home-page GET as B, and replays each object GET as B with
every URL DENIED for B (no lab labels: ZAP alone decides what a refusal is: status
301/302/303/307/401/403/404 or a refusal text). Its alert 10102 counts as `active_idor` in
`oracles/zap/compare.py`: a ground-truth read ZAP confirms and the scanner missed fails the run;
ZAP alerts on public, shared or B's-own-data URLs are oracle noise (zap_fp), logged, never a
failure.

Three IDOR sites: `av-idor` (HTML pages), `av-idor2` (JSON path ids, UUIDs, keys and refs linked
from HTML) and `av-idor3` (a single-page app whose object URLs appear only in its JSON API's
responses). av-idor3 also names a cancel link and a route template; `run.sh` fails if the
target's own access record shows either was requested. Its API also names four lists filtered
by the caller's owner id: orders (no owner check: reported), receipts (owner-checked, 403), activity
(public) and a team list both accounts belong to (shared): only orders may be reported.

Not offered: an "unauthenticated object read" finding (A's marker served without a session). The
lab's own truth shows why: a deliberately public document that names its author is the same
observation, so it cannot be told from missing authentication without guessing.
