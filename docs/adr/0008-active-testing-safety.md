# ADR-0008 — Phase 4B: active testing runs on a separate, fenced path

- **Status:** accepted for building and lab measurement. Turning it on for any real or external
  target is a founder decision, after the evidence in §8 has been delivered.
- **Date:** 2026-11-23
- **Context owner:** Phase 4B (active / DAST modules)
- **Touches:** GUARDHUB_STANDARDS §2.3 (do no harm), §2.4 and §9.2 (permission), §9.1 (audit),
  §8.3 (module flags); ADR-0001, ADR-0002, ADR-0003

## Context

Phase 4B adds tests that **send payloads**: reflected XSS, SQL injection, open redirect, SSRF, CORS
origin reflection, and IDOR. Every safety property GuardHub has today assumes passive scanning:

- **The probe client sends only GET and HEAD,** with no body, cookies or credentials
  (`probe/client.go`, `docs/architecture.md` "GET and HEAD only").
- **The scanner trusts the API on ownership.** `runScan` runs no ownership check; only `SelfScan`
  verifies. The API re-proves ownership only when the proof is older than 30 days
  (`projects/scanning.py` `REVERIFY_AFTER`).
- **Missing controls:** there is no kill switch, no global pause, no per-scan cancel, and no record
  of what was sent.
- **Weak backoff:** retries cover only 429 and 503. Nothing slows or stops a scan as other 5xx
  answers pile up.
- **No consent record:** there is no field for the explicit consent §9.2 requires for deep tests.

Active testing must not weaken any of this for passive scans. A bug in an active module must not
reach a target that has not been fenced in.

## Decision

### 1. A separate job kind and client; passive scans are untouched

- **A new job kind.** Active tests run as a new queue job kind, `active_scan` (wire protocol v1,
  ADR-0002, a new `kind` value). The scanner refuses unknown kinds today, so an older scanner
  drops these jobs instead of running them.
- **A separate client.** They use `active.Client`, built on the probe package's dialer and IP
  guard. `probe.Client` stays GET/HEAD-only, and passive checks cannot reach the active client:
  `checks.Target` never carries it.
- **Payloads come only from the reviewed catalogue.** `active.Client` sends only `active.Request`
  values that the payload catalogue builds (§5). There is no API that takes a free-form body or
  URL.
- **A hard scanner switch.** The scanner accepts `active_scan` jobs only when
  `SCANNER_ACTIVE_ENABLED=true`, which is false by default and in production. Without it, the job
  fails with `active_disabled` before any request is sent.

### 2. Scope guard: exact origin, re-proven ownership, recorded consent, every request

- **Ownership, every time.** Before the first request of every active scan, the scanner itself
  re-proves ownership (`verifyOwnership`: well-known file, meta tag or DNS TXT). This includes
  targets the API marks as trusted domains (ADR-0003 is not a bypass here). No proof, no requests:
  the job fails with `ownership_not_verified`.
- **Recorded consent.** The API sends an active scan only for a project with a recorded **active
  testing consent**:
  - who gave it, when, which consent-text version, which origin, and which modules;
  - it is written to the audit log (`project.active_consent`), and revocable at any time.
  - The consent text is legal text and is **not** written by engineering; see §8.
- **Exact scope, on every request.** The scope is the exact origin (scheme, host and port) plus
  optional path prefixes the user excluded.
  - `active.ScopeGuard` checks **every** request, after resolving relative URLs and after each
    redirect hop.
  - Another host, scheme or port, a subdomain, or an excluded path is refused. It never reaches
    the network and is logged as `scope_refused`.
  - Redirects are not followed except same-origin ones, at most 3.
- **The lab exception.** The validation lab skips ownership and consent only for `*.lab.test`
  hosts on the scanner's allowlist. This is the same rule as `ScanLabOrigin`, and it is not a
  configuration option.

### 3. Kill switch

- **Global switch.** The Redis key `gh:active:kill` stops all active testing. The admin sets and
  clears it through an audited endpoint (`active.kill` / `active.resume`).
- **Per-scan switch.** `gh:active:kill:<scan_id>` stops one scan; the user's "stop" button sets it.
- **Checked before every request.** The scanner reads both keys before each request (cached for
  at most 1 s) and checks the job context.
  - Once killed, no further request is sent, and the scan ends as `killed` with its request log.
  - Redis unreachable means killed: the check fails closed.
- **Measured.** The lab measures the time from setting the key to the last request. The target
  is ≤ 2 s; the proof is a test plus a lab run.

### 4. Rate limiter and circuit breaker (do no harm)

- **Rates and budgets:**
  - 1 request per second per host by default, burst 1;
  - at most 300 requests per scan and 100 per module. A spent scan budget stops the scan; a spent
    module budget ends only that check, reported as incomplete (`budget_exceeded`), and the next
    check runs within what is left of the scan budget;
  - one active scan per origin at a time.
- **Backoff on stress:** any 429 or 503 backs off. `Retry-After` is honoured up to 30 s; above
  that, the scan stops.
- **Circuit breaker.** The scan stops (`target_stressed`) on any of:
  - 3 consecutive 5xx answers;
  - a median latency over the last 10 requests above 3× the baseline taken at scan start;
  - any connection failure after the target had answered.
- **Methods: GET, plus a narrow POST lane for `active_auth` and `active_forms` (§4 amendment, signed
  2026-12-06).** Query-string parameters are the only GET injection point. State-changing requests
  stay out of the general path, because a POST can store a payload or change data even when the test
  looks harmless. The exception is the login and password-reset forms, which need a POST to be
  exercised at all:
  - **Only `active_auth` and `active_forms`** build POST requests, and only through the typed
    constructors in `active/post.go` — a module still cannot send arbitrary bytes. The body is
    `application/x-www-form-urlencoded`, assembled from (a) the fields a parsed form already carries
    (hidden tokens, defaults), (b) the fixed catalogue usernames `auth.user.absent1/2` (GuardHub's
    `.invalid` canary, never a real inbox) and the fixed wrong password `auth.pass.wrong`, and
    (c) one consented test account's own credentials. Credential values are held for the scan only
    and never reach the request log, the scorecard or a finding — the log records field **names**
    (secret fields marked), never values.
  - **Only login, password-reset and the forms carrying them**, discovered on the exact origin, are
    posted to. **No body that stores or changes data** is sent: enumeration always uses the fixed
    wrong password, so no session is ever created; a reset submit sends exactly one real reset
    request to the consented test account.
  - **Caps (client-enforced, `Client.reserveForm`):** at most **3** submissions per technique and
    form action, and at most **1** real-account submission per technique in the whole scan: one
    real login (session fixation), one wrong-password attempt with the real username (username
    enumeration, next to two fixed-username probes) and one reset request (reset enumeration, next
    to two fixed-username probes) per scan, never more. The check acts on one login form and one
    reset form per scan. A POST response is never auto-followed, and a POST redirect is never
    re-issued as a POST. Every §4 rate/scope/kill/budget fence still applies.
  - **`active_forms` (POST-form injection)** puts the GET checks' reviewed values into the
    username/email field of the same one login form and one reset form: the inert XSS markers
    (`forms.xss.tag`, then `forms.xss.attr` only where the first came back) and the read-only quote
    test (`forms.sqli.base` / `.quote` / `.ctl`: a never-registered canary username, the same with
    one quote, and with the quote doubled). A login form gets the fixed wrong password
    `forms.pass.wrong`. It never sends a real identity, never a boolean/tautology condition (a true
    condition in a login query could sign someone in), and every submit is anonymous (no session
    cookie). A fake identity with a wrong password creates no session and no account, and a reset for
    an account that does not exist sends nothing, so **no body stores or changes data**. Forms whose
    action, id or submit label names registration are never submitted by either POST-lane check,
    `active_auth` included (the filter sits in their shared form discovery: a submit could create
    an account). Caps: at most 3 submissions per technique (`forms.xss`, `forms.sqli`) and form action,
    no real-account submission at all.
  - **Still gated and off by default**, like every active module, and additionally bound to a
    go-live that is CLOSED: customer active testing of the POST lane needs ownership-verified
    targets, the customer's own two consented test accounts, and consent text that covers POST.
    Enforced in `customer_scan.py`: `active_forms` is offered and accepted only while the
    published terms version is in `POST_LANE_TERMS` (the founder-signed consent text,
    2026-12-06; fail-closed for any other version); `active_auth`, like `active_idor`, is not
    offered to customers until a path hands the customer's test accounts to the scanner.
- **Live-but-closed classes (founder policy, 2026-12-18).** `active_cmdi`, `active_path_traversal`,
  `active_ssti`, `active_crlf` and `active_graphql` — and every new or sensitive active class after
  them (XXE, …) — are **not offered to customers** even when switched on, until ONE consolidated
  terms update names each class and its method. No per-module terms changes; until then they run
  only on our own owned/verified targets for validation (`customer_scan.py`,
  `NEEDS_CONSOLIDATED_TERMS`, fail-closed; a new class is added there in its own PR).
- **GraphQL lane (§4 GraphQL amendment, approved by the founder 2026-12-18).** GraphQL injection
  needs a value in a query *argument*, and many GraphQL servers answer POST only. The lane is as narrow
  as the form lane:
  - **Only `active_graphql`** builds GraphQL requests, and only through the typed constructors in
    `active/graphql.go`: the catalogue's one introspection query (`graphql.schema`), or a read-only
    query the package builds from a fixed template, `query($v:T){field(arg:$v)}` (plus
    `{__typename}` for an object field). `field` and `arg` must be GraphQL names (validated), `T` is
    `String`, `String!`, `ID` or `ID!`, and the catalogue value travels in the **variables**, never in
    the query text. The operation is always a `query`: no request can be a mutation or subscription,
    whatever names a schema holds.
  - **Read-only by construction, not by a runtime parser.** The scanner does not parse its own
    GraphQL. It cannot send anything but a query because (1) the only documents it can build are the
    catalogue's `graphql.schema` (the `{` shorthand of a query) and the fixed template above, which
    always begins `query(`; (2) `field` and `arg` must match the GraphQL Name production
    `^[_A-Za-z][_0-9A-Za-z]{0,63}$`, so a schema-supplied name cannot add braces, an operation or a
    second definition; (3) the value is JSON-encoded into `variables` and never reaches the document.
    Two tests enforce it: `TestGraphqlPayloadsQueryOnly` (the catalogue document holds only braces,
    names and spaces, never `mutation`/`subscription`; values match `^[A-Za-z0-9']{1,32}$`) and
    `TestGraphQLLaneBuildsQueriesOnly` (the exact template is built, the value is absent from the
    document, bad names/types and other modules' payloads are refused).
  - **POST lane, precisely:** every GraphQL request goes by **GET first** (`?query=…&variables=…`).
    Only an endpoint that answered that GET with **405** is asked again by **POST**, with an
    `application/json` body `{"query", "variables"}`. POSTs are capped at **16 per endpoint path** in a
    scan (`Client.reserveGraphQLPost`, then `ErrFormBudget`). A GraphQL request, GET or POST, **never
    follows a redirect**.
  - **Anonymous:** a GraphQL request never carries a session cookie (the client refuses one with
    `ErrOutOfScope`). The request log records `field.arg` (or `schema`), never the value.
  - **Values:** only `graphql.sqli.base` / `.quote` / `.ctl` (a word, the word with one quote, the
    word with the quote doubled): no boolean or tautology condition, no comment, nothing that writes.
    At most 4 String/ID arguments per endpoint, 3 requests each.
  - Every §4 rate/scope/kill/budget fence still applies. **Not offered to customers** until a published
    terms version covers GraphQL POSTs (`customer_scan.py`, `NEEDS_CONSOLIDATED_TERMS`, fail-closed).
- **Discovery reach (same-origin, breadth-first).** Injection points come from the query
  parameters of links, the inputs of GET forms, and — so single-page apps and REST/GraphQL
  endpoints named only in JavaScript are reached — the path-like string literals in a page's
  inline `<script>` elements and in a bounded number (default 6) of its same-origin script
  files. No script is executed: the bytes are read, not run. Every harvested URL passes exactly
  the same fences as a link — same origin, not a static asset, not a state-changing verb
  (`unsafeLink`) — and, when requested, every §4 rate/scope/kill fence. Harvesting changes only
  how much of a site discovery sees; it adds no method, no payload, and no way to bypass do-no-
  harm. The page/depth/point budgets still bound the whole crawl.

### 5. Payload catalogue and the do-no-harm review

Every payload lives in one reviewed file, `apps/scanner/internal/active/payloads.go`, with an id,
the module, the exact bytes, and why it is harmless. CI rejects any payload that:

- contains a statement that writes or locks data: `INSERT`, `UPDATE`, `DELETE`, `DROP`,
  `TRUNCATE`, `ALTER`, `CREATE`, `GRANT`, `EXEC`, `xp_`, `INTO OUTFILE`, `LOAD_FILE`, stacked `;`
  queries;
- delays the server (`SLEEP`, `BENCHMARK`, `pg_sleep`, `WAITFOR`). Time-based SQLi is out: it
  holds database connections;
- runs script in a browser by itself. XSS payloads are inert markers: they show whether `<`, `>`
  and `"` come back unencoded in an HTML context, and nothing executes;
- points SSRF or open-redirect probes anywhere but GuardHub's own canary or OOB names (§6). No
  internal addresses or cloud metadata URLs are ever sent;
- is longer than 256 bytes;
- carries a line break, or names GuardHub's header `X-Guardhub-Crlf`, outside the CRLF shape: an
  `active_crlf` query payload is a lower-case word, exactly one line break (CR LF or a bare LF) and
  `X-Guardhub-Crlf: gh7c1`, nothing after it, with the same text with a space for the break as its
  control. Never an empty line (no second response, no body), never a header a browser, proxy or
  cache acts on (`Set-Cookie`, `Location`, `Content-*`, `Cache-Control`...). `cmdi.nl`'s newline is a
  shell separator reviewed under the command-injection rules.

GraphQL payloads (§4 GraphQL amendment) have two placements of their own: `InGraphQL`, a whole
shorthand query with no argument and no variable (braces and names only, never the mutation or
subscription keyword), and `InGraphQLVar`, the value of the lane's one String/ID variable (a word
with quotes at most: data, never GraphQL syntax). `TestGraphqlPayloadsQueryOnly` enforces both;
read-only is guaranteed by construction (§4 GraphQL lane), not by parsing at run time. Second review:
the founder approved `graphql.schema`, `graphql.sqli.base` (`gh7q`), `.quote` (`gh7q'`) and `.ctl`
(`gh7q''`) on 2026-12-18.

**The page's own value (`{orig}`).** A blind SQLi condition must keep the row the page shows,
so the two boolean payloads start with the parameter's own value (`3 AND 7=7` for a page linked
with `id=3`). Only the `active` package fills `{orig}`, from the target URL, and only with a
value of the payload's anchor shape: digits (at most 18) for the numeric payload; letters, digits
and `@ . _ -` (at most 64, no `--`) for the quoted one. Anything else (a quote, a space, `;`, a
parenthesis, a comment, a longer value, no value) becomes `1`, the earlier fixed value. The anchor
is therefore always one literal operand, and the logic sent is only the reviewed text around it;
CI runs the review above on each anchored payload with the fallback and the longest anchor of
its shape. Second review: founder, 2026-11-25.

**Reviews:**

- **New payloads need a second review.** Every new payload is reviewed against this list in its
  PR (the do-no-harm payload review, Gate M).
- **Detection rule:** detection compares the answer to the payload's answer with a baseline and
  with a negative control, a harmless value of the same shape. A difference that also appears
  with the control is not a finding.

### 6. Out-of-band (OOB) harness

- **What it is.** Blind SSRF needs a listener the target can reach: a collaborator that records
  DNS and HTTP interactions for unique, random, per-probe names (`<token>.<oob-domain>`). The
  scanner polls it for its tokens only, and tokens expire after the scan.
- **In the lab:** the lab runs its own collaborator (`oob.lab.test`, DNS and HTTP).
- **For real targets:** this needs a domain and server the founder controls, with DNS
  delegation. That is a founder decision (DNS change, possibly cost), so the SSRF module is
  lab-only until it is made.

### 7. Request log (payload record)

- **Every request is logged,** sent or refused, in `active_request_log`. It is append-only, like
  `audit_logs`, with the same trigger. Each row holds:
  - scan id, module and payload id;
  - method, path, parameter name, and the payload's SHA-256 (the payload is in the catalogue);
  - status, response length, latency;
  - outcome: `sent`, `scope_refused`, `killed`, `budget`, `breaker`.
- **Who sees it:** the user sees it as "what GuardHub sent" for their scan, and the admin sees all
  of it.
- **Retention:** 30 days (founder decision 2026-11-25; was 90 in the first draft). A daily job
  (`purge_active_request_log`, 04:40 UTC) calls `active_request_log_purge()` (migration 0018),
  the only way a row leaves the table: the trigger lets a DELETE through only inside that
  function and only for rows recorded more than 30 days ago. Each purge that removes rows is
  audited (`active_request_log.purged`).
- **Masking:** response bodies are not stored. Evidence follows the existing masking rules.

### 8. What turns active testing on for a real target (founder's checkpoint)

Building, merging and lab-measuring active modules is in scope. They ship **disabled**: module
flags off, `SCANNER_ACTIVE_ENABLED=false`, and no consent UI exposed.

Turning any of it on for a real or external target is the founder's decision, after delivery of:

1. live proof that the scope guard refuses out-of-scope requests and that the kill switch stops
   a running scan within the measured time;
2. the consent, terms and ToS text in Turkish (and English), for legal review. Engineering
   provides the facts (what is sent, how often, what is logged); it does not write the legal
   text;
3. the OOB collaborator infrastructure (domain, DNS, server), if SSRF is wanted.

**Owner targets (founder, 2026-11-25).** The live proof (item 1) passed on guardhub.dev
(2026-11-25 11:27Z, `docs/checkpoint-4b/kanit-plani.md`). The founder then allowed preparing
active scans of **GuardHub-owned** sites only: XSS, SQLi, open redirect, CORS and IDOR; SSRF stays
off until the OOB collaborator exists; customer targets stay off until the ToS, the consent UI and
OOB. The path is `POST /admin/active/owner-scan` (admin + MFA; `apps/api/guardhub_api/active/owner_scan.py`,
form on the admin Scans page). It queues an `active_scan` job only when every lock allows it,
checked on each request in this order:

1. founder approval (`ACTIVE_TESTING_APPROVED`);
2. each requested module switched on and not in maintenance; `active_ssrf` also needs a scanner
   reporting an OOB collaborator;
3. the kill switch released (unreadable = engaged);
4. a scanner reporting `SCANNER_ACTIVE_ENABLED=true` (the scanner refuses the job anyway when off);
5. the target is an `active` admin trusted domain (ADR-0003); the scanner proves ownership again
   at scan start with its token;
6. one active scan per origin (a Redis lock released when the scan ends, expiring after 16 min).

The admin's go is recorded as an `active_consents` row (`owner-internal-v1` + the SHA-256 of the
fixed owner statement) and audited (`active.scan.started`). IDOR test-account cookies go only to a
one-time Redis key the scanner reads and deletes (15 min TTL); they are never stored, logged,
audited or returned. All four switches ship off; this path changes none of them.

### 9. Accuracy (Gate M)

Each active module follows ADR-0007's method:

- **Lab:** it is measured on DVWA, OWASP Juice Shop and WebGoat (pinned images), plus small
  look-alike negatives, plus purpose-built lab sites (`test_corpus/active/avlab`, amended
  2026-11-24): the three apps together hold fewer than the gate's minimum of three known
  vulnerabilities for CORS, SSRF and IDOR, and almost no safe look-alikes with real parameters.
  Each av-* site puts known vulnerable lines next to safe look-alikes (encoded, bound, allow-
  listed, owner-checked).
- **Logged in, two accounts:** DVWA, WebGoat and av-idor are measured with two lab accounts
  (ADR-0008 §5), so IDOR and every check behind a login are measured too.
- **Route lists (lab only):** a manifest may list start paths (`start:`) for pages no link
  reaches (Juice Shop's API, WebGoat's lesson endpoints). The oracle gets the same list.
  Production discovery still starts from "/" only; a customer route list would be a later,
  separate decision. The `av-spa` site needs no `start`: its API is named only in JavaScript,
  so JS harvesting (§4) is what reaches it — the recall proof for that reach. Its vulnerable
  endpoint is listed `outside` (reachable only from JavaScript), and `/api/item` is the false-
  positive control for JS-discovered surface.
- **Path traversal (`active_path_traversal`):** the `av-lfi` site has two unsanitised file
  parameters that read `/etc/passwd` through `../` escapes, next to a `basename()` and an
  allow-list look-alike; DVWA's `fi` endpoint is the real-app case. The check reports only the
  strict Unix passwd signature (`root:…:0:0:`), absent from the page and from a no-escape
  control. ZAP's Path Traversal rule (6, in zap-stable) is the independent oracle.
- **OS command injection (`active_cmdi`):** feedback-only (no delays, §5): payloads run only
  `echo` of a shell-arithmetic marker (`gh7c$((7*191))x` -> `gh7c1337x`; the number is never
  sent, so a reflection cannot match), and a second multiplier must evaluate too. The `av-cmdi`
  site runs the lab container's real `/bin/sh` (read-only, isolated, 3 s cap) on two parameters,
  next to argument-list, allow-list and encoded-echo look-alikes. ZAP's Remote OS Command
  Injection rule (90020) is the independent oracle.
- **Server-side template injection (`active_ssti`):** arithmetic-only expressions in four engine
  families' delimiters around a marker (`gh7s{{7*191}}x` -> `gh7s1337x`; never sent, so a
  reflection cannot match, and a browser-side template is never seen), with the 7*193 control.
  Blind SSTI is outside the declared scope: proving it would need real code execution on the
  target. The `av-ssti` site renders two concatenated parameters with a toy engine whose
  expressions are an AST whitelist of plain arithmetic, next to fixed-template and encoded-echo
  look-alikes. ZAP's Server Side Template Injection rule (90035) is the independent oracle.
- **CRLF / response header injection (`active_crlf`):** a word, one line break (CR LF, or a bare LF
  for filters that remove only the CR LF pair) and GuardHub's one inert header `X-Guardhub-Crlf:
  gh7c1`, in each discovered query parameter. A finding needs that header, as a header of its own,
  in the answer to the payload and not in the answer to the control (the same text with a space for
  the break), so an echo into one header, or a site that always sends such a header, cannot match.
  The probe is never redirected (`active.NoFollow`): the first answer's own headers are the
  evidence, and NoFollow only ever removes requests. One break, never an empty line, nothing a
  browser or cache acts on, and the payload is in the request URL, so no cache key of another page
  can hold the answer. The `av-crlf` site writes four parameters into Location, Set-Cookie and
  Content-Disposition (one through a filter that removes only CR LF pairs), next to a CR/LF-removing
  redirect, a percent-encoded cookie, a 400 on control characters and a body-only echo; its
  redirects go only to its own pages (no open redirect). ZAP's CRLF Injection rule (40003) is the
  independent oracle.
- **GraphQL injection (`active_graphql`, GraphQL lane, §4):** for each usual mount path (`/graphql`,
  `/api/graphql`, `/v1/graphql`, `/graphql/v1`, `/gql`, plus discovered same-origin paths naming
  graphql/gql; at most 8) one read-only introspection query for the query root's fields
  (`graphql.schema`; JSON POST only where GET answered 405). For at most 4 String/ID arguments whose
  field needs no other argument: the word, the word with one quote, the word with the quote doubled. A
  finding (`graphql_sqli`) needs a database error in the quote's answer that neither the word nor the
  doubled quote shows, with the same status for word and control (a validator that refuses every
  quote is the lab's decoy). Introspection itself is the passive `graphql_exposure` finding
  (check-ids.json owner); an endpoint with introspection off is outside (the check cannot learn its
  arguments). ZAP has no GraphQL-argument injection oracle; the oracle is the lab's own design
  (`gqllab`: concatenated vs bound SQL over a read-only SQLite table, GET and POST-only endpoints, a
  quote-refusing decoy) checked by an independent client (`test_corpus/oracles/graphql/oracle_gql.py`)
  that never reads an error message: full introspection, then a true/false boolean pair per argument,
  judged on the data returned.
- **Authentication & session (`active_auth`, POST lane):** three sub-checks, each with its own
  0-FP rule. *session_fixation* — a session id issued by an anonymous GET of the login page is
  still valid and authenticated after a real login carrying it (the home marker shows), and the
  login did not rotate it. *username_enumeration* / *reset_enumeration* — the login or reset form
  answers the real account's username differently from two never-registered usernames that answer
  identically (the two agreeing is the stability control: a per-request nonce or timestamp makes
  them differ, so nothing is reported); the compared answer is status, the Set-Cookie name set, the
  Location path and the visible body with per-request tokens and the submitted identifiers removed.
  ZAP has no rule for these. The lab (`avlab` sites `av-auth` vulnerable, `av-auth2` rotating with a
  per-request nonce, `av-auth-safe` rotating with generic messages) is checked by a second,
  from-scratch client (`test_corpus/oracles/auth`) that implements each property independently.
- **POST-form injection (`active_forms`, POST lane):** the active_xss marker rule (the HTML parser
  builds the inert marker element or attribute) and the active_sqli error rule (a quote shows a
  database error that the baseline and the doubled quote do not, and the doubled quote answers with
  the baseline's status), applied to the username field of one login and one reset form. Truth:
  ZAP's XSS (40012) and SQL injection (40018) rules attack the same POST form bodies; a POST alert
  of those rules counts for `active_forms` (never for the GET checks). Lab: `av-forms`, `av-forms2`
  (vulnerable, different field names and answer shapes) and `av-forms-safe` (encoded, bound, quote
  refused without an error); ZAP's POST alerts on other forms (DVWA's guestbook, CSP page) are
  `outside`.
- **Truth:** each app's own documented vulnerability list (DVWA modules, Juice Shop challenges,
  WebGoat lessons; for av-* sites the lines marked VULN in their source), confirmed by an
  independent tool run unmodified in the lab (OWASP ZAP's active scan, pinned, with the pinned
  `ascanrulesBeta` add-on for its CORS and SSRF rules; SSRF is confirmed through ZAP's own
  callback listener on the lab network). For `active_idor` the documented list is the truth, with two
  oracles: `test_corpus/oracles/idor` and ZAP's pinned Access Control add-on (alert 10102). The same holds for `active_auth`: ZAP has
  no matching rule, so the VULN lines and the auth oracle (`test_corpus/oracles/auth`) are the truth.
- **Anchored to the ground truth, not to ZAP (amended 2026-12-17):** the CI gate is the lab ground
  truth (the manifests). It fails on any scanner FP, FN or error against it, on a ground-truth
  vulnerability ZAP confirms and the scanner missed, and on a target ZAP did not measure. ZAP's
  own disagreements with the ground truth — an alert where the source says safe, or a VULN line
  it does not report — are oracle noise: listed in the Gate M summary and as CI warnings, never a
  failure. (ZAP's heuristic rules are not deterministic: two runs of the same commit raised a
  boolean-SQLi alert on a bound query and a path-traversal alert on a SQL error page, on
  different targets each time. ZAP runs single-threaded to keep that noise down.)
- **Declared scope:** a real vulnerability a check does not declare (e.g. XSS in a script
  context, a meta-refresh redirect, an allow-list bypass, ORDER BY injection) is listed as
  `outside`: it lowers "recall (all)" in the scorecard, not the gated recall.
- **Gate:** ≥ 95% precision and ≥ 80% recall within each module's declared scope, plus the payload
  review (§5).
- **Measured, not enabled:** a module that passes may be merged and deployed. It stays disabled.

## Consequences

- **Passive scanning is unchanged.** `probe.Client`, its budget and its GET/HEAD rule stay as
  they are.
- **New tables:** `active_consents` and `active_request_log`.
- **New admin endpoint:** the kill switch.
- **New job kind:** `active_scan`.
- **Fail-closed defaults:** a disabled flag, a missing proof, a missing consent, a Redis error or
  an unknown payload all mean nothing is sent.
- **GET-only scope:** stored XSS, POST-only injection points and authenticated areas beyond what
  IDOR needs are out of scope, and the modules' docs say so.
- **IDOR exception:** IDOR needs two accounts the user owns, given as session cookies for the
  scan only, never stored. It is the only module that sends credentials, and only the user's own.
