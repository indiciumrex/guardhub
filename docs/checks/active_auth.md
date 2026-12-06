# Check `active_auth` — authentication & session weaknesses (POST lane)

- **Code:** `apps/scanner/internal/activescan/auth.go` · POST lane: `internal/active/post.go` · tests: `auth_test.go`, `internal/active/payloads_test.go`
- **i18n:** `checks.json` → `active_auth` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0043); active (ADR-0008); POST lane (§4 amendment), shared with `active_forms`
- **Finding keys:** `session_fixation (high)`, `username_enumeration (medium)`, `reset_enumeration (medium)`
- **Decision record:** [ADR-0008](../adr/0008-active-testing-safety.md) §4 amendment

## What it detects

Three weaknesses of sign-in and password-reset flows, found with the customer's own two consented
test accounts (it is silent without them):

- **session fixation** — a session identifier issued before login is still valid, and
  authenticated, after the test account logs in with it, because the server never rotates the
  session on authentication;
- **username enumeration** — a login form answers a real username differently from unknown ones, so
  an attacker can learn which accounts exist;
- **reset enumeration** — the same, on a password-reset request form.

## How it works

The check needs a POST, so it runs on the narrow POST lane (ADR-0008 §4 amendment): the body is
`application/x-www-form-urlencoded`, built only from the parsed form's own fields, fixed catalogue
values, and the test account's credentials; credential values are never logged (only field names).
It acts on at most four login/reset forms, discovered on the exact origin.

- **session_fixation.** An anonymous GET of the login page yields a pre-login session cookie `C0`.
  The test account logs in (real username and password) carrying `C0`. A finding needs: the login
  did **not** rotate the session (no new session cookie value), **and** a GET of the landing page
  carrying `C0` shows the account's home marker (so the fixed id is authenticated). The real login
  is the one real login the lane allows in the scan.
- **Registration forms are skipped.** A form whose action, id/name/class or submit label names
  registration (sign up, register, join, create account) is never submitted: a fake username with
  a fixed password could create an account. The filter is in the form discovery shared with
  `active_forms`.
- **username_enumeration / reset_enumeration.** The form is submitted three times with the same
  fixed wrong password: once with the real account's username, then with two never-registered
  catalogue usernames (`auth.user.absent1/2`). Each answer is reduced to a signature — HTTP status,
  the set of Set-Cookie names, the Location path, and the visible body with HTML tags, the submitted
  identifiers, CSRF tokens / nonces and digits removed. A finding needs the two unknown usernames to
  produce the **same** signature (the stability control) **and** the real one to differ.

The lane allows at most 3 submissions per technique and form action, and 1 real-account
submission per technique in the whole scan (client-enforced); the check acts on one login form and
one reset form per scan. Enumeration never logs in (fixed wrong password), so no session is created; a
reset submit sends exactly one real reset request to the test account. The check runs last in the
active order, so it never takes budget from a check that already meets Gate M.

## Not reported (false-positive discipline)

- a login that rotates the session id (no fixation), or a pre-login page that sets no session;
- a form that answers every username with one generic message, or whose answers differ only in a
  per-request nonce/timestamp (the two unknown usernames then disagree, and nothing is reported);
- any site without the customer's two consented test accounts (the check does not run);
- password-strength, brute-force throttling, MFA and other auth topics (no 0-FP oracle yet,
  deferred).

## Ground truth (Gate M)

ZAP has no rule for these. The lab sites `av-auth` (vulnerable), `av-auth2` (rotating session, a
per-request nonce in every body) and `av-auth-safe` (rotating, generic messages) are the designed
truth, confirmed by an independent, from-scratch client (`test_corpus/oracles/auth/oracle_auth.py`,
compared by `compare_auth.py`) that implements each property with its own code.

## Safety (every active check, ADR-0008)

Off everywhere until the founder's checkpoint (`SCANNER_ACTIVE_ENABLED`, `ACTIVE_TESTING_APPROVED`;
migration 0043 registers the module disabled); exactly the verified origin with ownership re-proven
per scan and a recorded consent; kill switch, 1 request/s, per-scan and per-module budgets, circuit
breaker, append-only request log; payloads only from the reviewed catalogue. The POST lane adds its
own per-form caps and is additionally bound to a CLOSED go-live: customer POST-lane testing needs
ownership-verified targets, the customer's own two test accounts, and consent text covering POST.
