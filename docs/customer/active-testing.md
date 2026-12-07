# Active tests on customer sites (Phase 5B): built, OFF

Code: `apps/api/guardhub_api/active/customer_scan.py`, routes `/api/v1/projects/{id}/active…`,
panel "Active testing (beta)" on the customer's project page.

## Nothing goes out until every lock holds

The locks are checked in this order, on every request:

| # | Lock | Where | Today |
|---|---|---|---|
| 1 | The founder's go | `CUSTOMER_ACTIVE_TESTING_GO=true` (server `.env`) | not set: **off** |
| 2 | Final, published terms | `ACTIVE_TOS_VERSION` + `ACTIVE_TOS_SHA256`, and the file with exactly that hash in `LEGAL_DIR` (served at `/legal/active-testing`) | not set: **draft** |
| 3 | SSRF only: live OOB collaborator + its own go | a scanner reports `active_oob` (docs/admin/oob.md) AND `CUSTOMER_ACTIVE_SSRF_GO=true`. Without both, SSRF is not offered, a request for it is refused (`oob_not_configured` / `ssrf_not_live`), and the panel and the report say "SSRF is not covered in this plan". The other modules need neither. | collaborator live for owner targets; customer SSRF go **off** |
| 4 | Founder approval of active testing | `ACTIVE_TESTING_APPROVED` | on (owner targets) |
| 5 | Every requested module on | Module Center | 5 on, SSRF off |
| 6 | Kill switch released | Scans → kill switch (an unreadable switch counts as engaged) | released |
| 7 | Scanner switch | `SCANNER_ACTIVE_ENABLED` | on |
| 8 | The customer's own site, with a fresh §9.2 proof | re-proven if stale; the scanner proves it again at scan start | per site |
| 9 | The customer accepts exactly the current terms version | `active_consents` row (version + SHA-256) per scan | per scan |
| 10 | One active scan per site | origin lock | always |
| 11 | Form tests (POST lane, `active_forms`) only: terms that cover POST | the published `ACTIVE_TOS_VERSION` is in `POST_LANE_TERMS` (`2026-12-06`, the founder-signed consent text). Under any other version form tests are not offered and a request for them is refused (`terms_not_covering_forms`); the other modules are unaffected. | needs the 2026-12-06 terms published |

## The three operating preconditions, enforced

1. **One active scan per site at a time.** Origin lock (10).
2. **The request log is deleted after 30 days.** Migration 0018, daily purge at 04:40 UTC.
3. **The customer's own "Stop now" for a running scan.** It sets the per-scan kill key, which the
   scanner honours within about a second. Only the site's owner can stop it; another account
   gets 404.

The scope guard, budgets, GET-only requests, 1 request a second and the global kill switch
(ADR-0008) apply unchanged: the scan runs through the same scanner path as owner-target scans.
IDOR and the authentication check (`active_auth`) are not offered to customers: both need the
customer's test accounts, and no path yet hands those to the scanner. The form check
(`active_forms`) sends a few form submissions (POST, ADR-0008 §4) with a made-up identity only;
it is offered only under terms that cover POST (lock 11).

## Going live (the founder's gate; nothing here is done without the founder's "go")

1. Place the approved terms on the server as
   `/opt/guardhub/shared/legal/active-testing-<version>.txt` (UTF-8, LF; world-readable), and the
   Turkish translation as `active-testing-<version>.tr.txt`. Set `ACTIVE_TOS_VERSION=<version>` and
   `ACTIVE_TOS_SHA256=<sha256 of the English file>`. The API serves it at `/legal/active-testing`
   only while the file's hash matches (`apps/api/guardhub_api/legal.py`); a missing or changed
   file keeps the `terms_final` lock closed. The text never goes into the repository, and
   GuardHub does not write legal text (the draft is in Claude Docs).
2. Set `CUSTOMER_ACTIVE_TESTING_GO=true`.
3. Recreate the serving colour's api and scanner, then re-run gates A–K.

The OOB collaborator is no longer a go-live step: it only adds SSRF later. It serves owner and
trusted targets first; SSRF on customer sites is a separate founder decision
(`CUSTOMER_ACTIVE_SSRF_GO=true`).

To roll back, remove either the go or the terms; each one alone blocks every new customer active
scan. The
global kill switch stops running scans.
