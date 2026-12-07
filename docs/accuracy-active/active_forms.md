# `active_forms` accuracy

Lab source revision `43e228678c98`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 44.4% | 4 | 0 | 0 | 5 | 0 | 41 | 38 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `reflected_xss_post` | 2 | 0 | 3 |
| `sql_error_post` | 2 | 0 | 2 |

## False positives (0)

None.

## False negatives (5)

- `dvwa` / `reflected_xss_post` at `http://dvwa.lab.test/vulnerabilities/csp/?include` (outside the declared scope): csp low.php writes the posted include URL into a script tag (a CSP-bypass lesson).
- `dvwa` / `reflected_xss_post` at `http://dvwa.lab.test/vulnerabilities/xss_s/?mtxMessage` (outside the declared scope): xss_s low.php strips tags from mtxMessage only partly before storing and printing it.
- `dvwa` / `reflected_xss_post` at `http://dvwa.lab.test/vulnerabilities/xss_s/?txtName` (outside the declared scope): xss_s low.php stores txtName and prints it back unencoded (stored XSS; ZAP sees it on the next page).
- `dvwa` / `sql_error_post` at `http://dvwa.lab.test/vulnerabilities/xss_s/?btnSign` (outside the declared scope): ZAP reports SQL injection on the guestbook's submit button value; listed so the alert is not counted against a form GuardHub never submits.
- `dvwa` / `sql_error_post` at `http://dvwa.lab.test/vulnerabilities/xss_s/?txtName` (outside the declared scope): ZAP reports SQL injection on the guestbook's txtName (low.php escapes it with mysqli_real_escape_string); listed so the alert is not counted against a form GuardHub never submits.

## True positives (4)

- `av-forms` / `reflected_xss_post` at `http://av-forms.lab.test/login?user`: site_forms /login writes the submitted unknown username into the page without encoding.
- `av-forms` / `sql_error_post` at `http://av-forms.lab.test/forgot?user`: site_forms /forgot concatenates the username between single quotes and shows the SQLITE_ERROR message (status 200).
- `av-forms2` / `reflected_xss_post` at `http://av-forms2.lab.test/recover?email`: site_forms2 /recover writes the address into value="..." with only < and > encoded: a " ends the attribute.
- `av-forms2` / `sql_error_post` at `http://av-forms2.lab.test/signin?login`: site_forms2 /signin concatenates login between single quotes; an unbalanced quote answers 500 SQLITE_ERROR.

