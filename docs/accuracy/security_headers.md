# `security_headers` accuracy

Lab source revision `79bd862675df`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 22 | 0 | 0 | 0 | 0 | 137 | 125 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `clickjacking_unprotected` | 4 | 0 | 0 |
| `cookie_flags_missing` | 8 | 0 | 0 |
| `csp_missing` | 6 | 0 | 0 |
| `nosniff_missing` | 4 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (22)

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
- `jupyter-open` / `cookie_flags_missing` at `http://jupyter-open.lab.test:8888/lab?#set-cookie=_xsrf`: Set-Cookie: _xsrf=...; expires=...; Path=/ (no SameSite; HttpOnly is exempt for a CSRF double-submit cookie). Header oracle (CI header-truth, 2026-12) stored _xsrf; curl, local run of the same versions, 2026-12-05.
- `jupyter-open` / `cookie_flags_missing` at `http://jupyter-open.lab.test:8888/lab?#set-cookie=username-jupyter-open-lab-test-8888`: Set-Cookie: username-<host>-8888=...; HttpOnly; Path=/ (no SameSite). Header oracle (CI header-truth, 2026-12) stored username-jupyter-open-lab-test-8888; curl, local run of the same versions, 2026-12-05.
- `jupyter-pw` / `cookie_flags_missing` at `http://jupyter-pw.lab.test:8888/login?next=%2Flab%3F#set-cookie=_xsrf`: Set-Cookie: _xsrf=...; Path=/ on the login page (no SameSite; HttpOnly is exempt for a CSRF double-submit cookie). Same image, version and login page as jupyter-token, whose header oracle run (CI header-truth, 2026-12) observed this; header-truth checks this target itself in CI stored _xsrf; curl, local run of the same versions, 2026-12-05.
- `jupyter-token` / `cookie_flags_missing` at `http://jupyter-token.lab.test:8888/login?next=%2Flab%3F#set-cookie=_xsrf`: Set-Cookie: _xsrf=...; Path=/ on the login page (no SameSite; HttpOnly is exempt for a CSRF double-submit cookie). Header oracle (CI header-truth, 2026-12) stored _xsrf; curl, local run of the same versions, 2026-12-05.
- `leaky` / `clickjacking_unprotected` at `http://leaky.lab.test/`: Neither X-Frame-Options nor frame-ancestors.
- `leaky` / `csp_missing` at `http://leaky.lab.test/`: No Content-Security-Policy.
- `leaky` / `nosniff_missing` at `http://leaky.lab.test/`: No X-Content-Type-Options.
- `wordpress` / `clickjacking_unprotected` at `http://wordpress.lab.test/wp-admin/install.php`: The installer page sends neither X-Frame-Options nor frame-ancestors.
- `wordpress` / `csp_missing` at `http://wordpress.lab.test/wp-admin/install.php`: The installer page sends no Content-Security-Policy.
- `wordpress` / `nosniff_missing` at `http://wordpress.lab.test/wp-admin/install.php`: The installer page sends no X-Content-Type-Options.

