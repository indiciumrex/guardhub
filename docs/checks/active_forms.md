# Check `active_forms` — injection in sign-in and reset forms (POST lane)

- **Code:** `apps/scanner/internal/activescan/forms.go` · POST lane: `internal/active/post.go` (`FormInject`) · tests: `forms_test.go`, `internal/active/payloads_test.go`
- **i18n:** `checks.json` → `active_forms` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0044); active (ADR-0008); POST lane (§4 amendment)
- **Finding keys:** `reflected_xss_post (medium)`, `sql_error_post (high)`
- **Decision record:** [ADR-0008](../adr/0008-active-testing-safety.md) §4 amendment

## What it detects

The two GET injection checks' proven techniques, applied to the one place a GET-only scan cannot
reach on most sites: the username/email field of a sign-in form and of a password-reset form.

- **reflected_xss_post** — the form's answer turns the submitted username into HTML (an error such
  as "no account named …", or the form re-filled with the value);
- **sql_error_post** — a single quote in the username field makes the answer show a database error
  that the doubled quote (valid SQL) does not: the value is concatenated into an SQL string.

## How it works

It acts on the same forms the auth check discovers (POST, exact origin, a username/email field;
login = with a password field, reset = without one and with a reset hint), at most **one login
form and one reset form per scan**. A form whose action, id/name/class or submit label names
registration (sign up, register, join, create account) is never submitted: a submit there could
create an account.

Every submit is anonymous (no session cookie, never the consented account's) and carries only the
form's own other fields, one catalogued value in the username field and, on a login form, the
fixed wrong password `forms.pass.wrong`. There is no real identity at all, so the login always
fails and a reset names no account: nothing is created, stored or changed.

- **reflected_xss_post.** Submit `forms.xss.tag` (the active_xss tag marker). A finding needs the
  answer to be HTML and the HTML parser to build the inert marker element. Only when the marker's
  prefix came back at all (written somewhere, e.g. encoded or inside an attribute), submit
  `forms.xss.attr` (the attribute break-out marker); a finding needs the parser to build the inert
  `data-gh7a` attribute. At most 2 submits per form.
- **sql_error_post.** Submit a never-registered username on GuardHub's canary
  (`forms.sqli.base`), then the same with one quote (`forms.sqli.quote`). Only if the quote's answer
  shows a database error the baseline does not, submit the doubled quote (`forms.sqli.ctl`). A
  finding needs the doubled quote to show no database error **and** to answer with the baseline's
  HTTP status. At most 3 submits per form. No boolean or tautology payload is ever sent (a true
  condition in a login query could sign someone in), and no comment or second statement.

The client caps each technique at 3 submissions per form action (`forms.xss:`, `forms.sqli:`), so
a whole scan sends at most 10 form submits. The check runs last in the active order, so it never
takes budget from a check that already meets Gate M.

## Not reported (false-positive discipline)

- an answer that echoes the username encoded, or as text the HTML parser does not turn into the
  marker;
- a quote that is refused (400/403, a WAF) without a database error, or an error the baseline or
  the doubled quote also shows (a page that always errors);
- a doubled quote that answers with a different status than the baseline;
- registration forms (never submitted) and every other POST form (outside the declared scope);
- boolean/blind SQL injection in POST fields, stored XSS, CSRF (deferred: no 0-FP rule without
  data-changing submits).

## Ground truth (Gate M)

OWASP ZAP spiders the lab forms and attacks their POST bodies with its XSS (40012) and SQL
injection (40018) rules; a POST alert of those rules is the oracle for `active_forms`
(`test_corpus/oracles/zap/compare.py`). Lab sites: `av-forms` (login echo XSS, reset SQL error),
`av-forms2` (sign-in SQL error with HTTP 500, recover attribute re-fill XSS) and `av-forms-safe`
(encoded echo and re-fill, bound queries, quotes refused without an error). ZAP's POST alerts on
DVWA's guestbook and CSP pages are listed `outside` (not login/reset forms; the guestbook stores
what is posted and is never submitted).

## Safety (every active check, ADR-0008)

Off everywhere until the founder's checkpoint (`SCANNER_ACTIVE_ENABLED`, `ACTIVE_TESTING_APPROVED`;
migration 0044 registers the module disabled); exactly the verified origin with ownership re-proven
per scan and a recorded consent; kill switch, 1 request/s, per-scan and per-module budgets, circuit
breaker, append-only request log (field names only, never values); payloads only from the reviewed
catalogue. The POST lane is additionally bound to a CLOSED go-live: customer POST-lane testing needs
ownership-verified targets and consent text covering POST.
