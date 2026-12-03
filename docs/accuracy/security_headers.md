# `security_headers` accuracy

Lab source revision `15f62cf90683`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 18 | 0 | 0 | 0 | 0 | 134 | 125 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `clickjacking_unprotected` | 4 | 0 | 0 |
| `cookie_flags_missing` | 4 | 0 | 0 |
| `csp_missing` | 6 | 0 | 0 |
| `nosniff_missing` | 4 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (18)

- `ck-samesite-bad` / `cookie_flags_missing` at `https://ck-samesite-bad.lab.test/#set-cookie=sid`: Go's net/http parses the unrecognised SameSite value as the default mode, so security_headers reports SameSite missing for this cookie (nginx/ck.conf). cookie_depth reports the distinct fact that the value present is invalid.
- `ck-samesite-none` / `cookie_flags_missing` at `https://ck-samesite-none.lab.test/#set-cookie=sessionid`: The Set-Cookie header (nginx/ck.conf) has no Secure attribute on an https response (SameSite=None is a valid value, so only Secure is reported missing here).
- `ck-secure` / `cookie_flags_missing` at `https://ck-secure.lab.test/#set-cookie=__Secure-sid`: The Set-Cookie header (nginx/ck.conf) has no Secure attribute on an https response.
- `drupal` / `clickjacking_unprotected` at `http://drupal.lab.test/core/install.php`: The installer page sends neither X-Frame-Options nor frame-ancestors.
- `drupal` / `csp_missing` at `http://drupal.lab.test/core/install.php`: The installer page sends no Content-Security-Policy.
- `drupal` / `nosniff_missing` at `http://drupal.lab.test/core/install.php`: The installer page sends no X-Content-Type-Options.
- `dvwa` / `clickjacking_unprotected` at `http://dvwa.lab.test/login.php`: /login.php sends neither X-Frame-Options nor CSP frame-ancestors.
- `dvwa` / `cookie_flags_missing` at `http://dvwa.lab.test/login.php#set-cookie=security`: Cookie 'security' is set with HttpOnly but without SameSite.
- `dvwa` / `csp_missing` at `http://dvwa.lab.test/login.php`: /login.php (the page / redirects to) sends no Content-Security-Policy.
- `dvwa` / `nosniff_missing` at `http://dvwa.lab.test/login.php`: /login.php sends no X-Content-Type-Options.
- `grafana` / `csp_missing` at `http://grafana.lab.test:3000/login`: /login sends no Content-Security-Policy.
- `juice-shop` / `csp_missing` at `http://juice-shop.lab.test:3000/`: GET / has no Content-Security-Policy (only XCTO, XFO SAMEORIGIN, Feature-Policy).
- `leaky` / `clickjacking_unprotected` at `http://leaky.lab.test/`: Neither X-Frame-Options nor frame-ancestors.
- `leaky` / `csp_missing` at `http://leaky.lab.test/`: No Content-Security-Policy.
- `leaky` / `nosniff_missing` at `http://leaky.lab.test/`: No X-Content-Type-Options.
- `wordpress` / `clickjacking_unprotected` at `http://wordpress.lab.test/wp-admin/install.php`: The installer page sends neither X-Frame-Options nor frame-ancestors.
- `wordpress` / `csp_missing` at `http://wordpress.lab.test/wp-admin/install.php`: The installer page sends no Content-Security-Policy.
- `wordpress` / `nosniff_missing` at `http://wordpress.lab.test/wp-admin/install.php`: The installer page sends no X-Content-Type-Options.

