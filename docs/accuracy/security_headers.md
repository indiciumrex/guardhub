# `security_headers` accuracy

Lab source revision `48d0ea36c7cb`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 64 | 0 | 0 | 0 | 0 | 320 | 290 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `clickjacking_unprotected` | 17 | 0 | 0 |
| `cookie_flags_missing` | 10 | 0 | 0 |
| `csp_missing` | 18 | 0 | 0 |
| `nosniff_missing` | 19 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (64)

- `airflow` / `clickjacking_unprotected` at `http://airflow.lab.test:8080/login/?next=http://airflow.lab.test:8080/home`: No X-Frame-Options and no CSP: Airflow adds 'X-Frame-Options: DENY' only when [webserver] x_frame_enabled is False, and its default is True (airflow/www/extensions/init_security.py, config.yml, 2.11.2).
- `airflow` / `csp_missing` at `http://airflow.lab.test:8080/login/?next=http://airflow.lab.test:8080/home`: Header oracle (CI header-truth, 2026-12): /login/ is an HTML 200 with no Content-Security-Policy header and no meta CSP (Observatory not invoked); Airflow 2.11.2 and Flask-AppBuilder 4.5.4 set none.
- `airflow` / `nosniff_missing` at `http://airflow.lab.test:8080/login/?next=http://airflow.lab.test:8080/home`: No X-Content-Type-Options: neither Airflow 2.11.2 (airflow/www) nor Flask-AppBuilder 4.5.4 sets it.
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
- `mongo-express` / `clickjacking_unprotected` at `http://mongo-express.lab.test:8081/`: No X-Frame-Options and no CSP frame-ancestors: mongo-express 1.0.2 sets no security headers (lib/router.js: body-parser, cookie-parser, express-session, method-override only).
- `mongo-express` / `cookie_flags_missing` at `http://mongo-express.lab.test:8081/#set-cookie=mongo-express`: The express-session cookie 'mongo-express' (config.default.js cookieKeyName) uses express-session's default cookie options: HttpOnly, no SameSite. Header oracle (CI header-truth, 2026-12) stored it from the / response.
- `mongo-express` / `csp_missing` at `http://mongo-express.lab.test:8081/`: Header oracle (CI header-truth, 2026-12): / is an HTML 200 with no Content-Security-Policy header and no meta CSP (Observatory not invoked). mongo-express 1.0.2 uses no helmet or header middleware (lib/router.js).
- `mongo-express` / `nosniff_missing` at `http://mongo-express.lab.test:8081/`: No X-Content-Type-Options: mongo-express 1.0.2 sets no security headers (lib/router.js).
- `oa-adminer` / `cookie_flags_missing` at `http://oa-adminer.lab.test:8080/#set-cookie=adminer_sid`: Adminer sets adminer_sid without Secure over plain HTTP; the header oracle's set-cookie line (CI header-truth run 51599506273) shows its attributes: path=/; HttpOnly, no Secure.
- `oa-consul` / `nosniff_missing` at `http://oa-consul.lab.test:8500/ui/`: /ui/ sends no X-Content-Type-Options: nosniff. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-flink` / `clickjacking_unprotected` at `http://oa-flink.lab.test:8081/`: the root page sends neither X-Frame-Options nor a CSP frame-ancestors. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-flink` / `csp_missing` at `http://oa-flink.lab.test:8081/`: the root page sends no Content-Security-Policy. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-flink` / `nosniff_missing` at `http://oa-flink.lab.test:8081/`: the root page sends no X-Content-Type-Options: nosniff. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-httpd` / `clickjacking_unprotected` at `http://oa-httpd.lab.test/`: the root page sends neither X-Frame-Options nor a CSP frame-ancestors. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-httpd` / `csp_missing` at `http://oa-httpd.lab.test/`: the root page sends no Content-Security-Policy. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-httpd` / `nosniff_missing` at `http://oa-httpd.lab.test/`: the root page sends no X-Content-Type-Options: nosniff. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-jaeger` / `clickjacking_unprotected` at `http://oa-jaeger.lab.test:16686/`: the root page sends neither X-Frame-Options nor a CSP frame-ancestors. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-jaeger` / `csp_missing` at `http://oa-jaeger.lab.test:16686/`: the root page sends no Content-Security-Policy. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-jaeger` / `nosniff_missing` at `http://oa-jaeger.lab.test:16686/`: the root page sends no X-Content-Type-Options: nosniff. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-jenkins` / `csp_missing` at `http://oa-jenkins.lab.test:8080/`: the root page sends no Content-Security-Policy. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-kafkaui` / `csp_missing` at `http://oa-kafkaui.lab.test:8080/`: the root page sends no Content-Security-Policy. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-mailpit` / `clickjacking_unprotected` at `http://oa-mailpit.lab.test:8025/`: the root page sends neither X-Frame-Options nor a CSP frame-ancestors. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-mailpit` / `nosniff_missing` at `http://oa-mailpit.lab.test:8025/`: the root page sends no X-Content-Type-Options: nosniff. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-nginxstatus` / `clickjacking_unprotected` at `http://oa-nginxstatus.lab.test/`: the root page sends neither X-Frame-Options nor a CSP frame-ancestors. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-nginxstatus` / `csp_missing` at `http://oa-nginxstatus.lab.test/`: the root page sends no Content-Security-Policy. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-nginxstatus` / `nosniff_missing` at `http://oa-nginxstatus.lab.test/`: the root page sends no X-Content-Type-Options: nosniff. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-nodered` / `clickjacking_unprotected` at `http://oa-nodered.lab.test:1880/`: the root page sends neither X-Frame-Options nor a CSP frame-ancestors. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-nodered` / `csp_missing` at `http://oa-nodered.lab.test:1880/`: the root page sends no Content-Security-Policy. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-nodered` / `nosniff_missing` at `http://oa-nodered.lab.test:1880/`: the root page sends no X-Content-Type-Options: nosniff. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-nomad` / `nosniff_missing` at `http://oa-nomad.lab.test:4646/ui/`: /ui/ sends no X-Content-Type-Options: nosniff. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-prometheus` / `clickjacking_unprotected` at `http://oa-prometheus.lab.test:9090/query`: /query sends neither X-Frame-Options nor a CSP frame-ancestors. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-prometheus` / `csp_missing` at `http://oa-prometheus.lab.test:9090/query`: /query sends no Content-Security-Policy. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-prometheus` / `nosniff_missing` at `http://oa-prometheus.lab.test:9090/query`: /query sends no X-Content-Type-Options: nosniff. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-pushgateway` / `clickjacking_unprotected` at `http://oa-pushgateway.lab.test:9091/`: the root page sends neither X-Frame-Options nor a CSP frame-ancestors. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-pushgateway` / `csp_missing` at `http://oa-pushgateway.lab.test:9091/`: the root page sends no Content-Security-Policy. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-pushgateway` / `nosniff_missing` at `http://oa-pushgateway.lab.test:9091/`: the root page sends no X-Content-Type-Options: nosniff. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-tomcat` / `clickjacking_unprotected` at `http://oa-tomcat.lab.test:8080/`: the root page sends neither X-Frame-Options nor a CSP frame-ancestors. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-tomcat` / `csp_missing` at `http://oa-tomcat.lab.test:8080/`: the root page sends no Content-Security-Policy. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-tomcat` / `nosniff_missing` at `http://oa-tomcat.lab.test:8080/`: the root page sends no X-Content-Type-Options: nosniff. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-traefik` / `clickjacking_unprotected` at `http://oa-traefik.lab.test:8080/dashboard/`: /dashboard/ sends neither X-Frame-Options nor a CSP frame-ancestors. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `oa-traefik` / `nosniff_missing` at `http://oa-traefik.lab.test:8080/dashboard/`: /dashboard/ sends no X-Content-Type-Options: nosniff. The header oracle's raw header line (CI header-truth run 51599506273) shows it.
- `rabbitmq` / `clickjacking_unprotected` at `http://rabbitmq.lab.test:15672/`: No X-Frame-Options and no frame-ancestors: RabbitMQ 4.3.8's default management CSP is "script-src 'self'; object-src 'self'; base-uri 'none'" (deps/rabbitmq_management/Makefile), and X-Frame-Options is sent only when management.headers.frame_options is configured (rabbit_mgmt_headers.erl); 10-defaults.conf sets none. Header oracle (CI header-truth, 2026-12): the page carries a CSP (Observatory was invoked) and no other script host.
- `rabbitmq` / `nosniff_missing` at `http://rabbitmq.lab.test:15672/`: No X-Content-Type-Options: RabbitMQ 4.3.8 sends it only when management.headers.content_type_options is configured (rabbit_mgmt_headers.erl); the image's 10-defaults.conf sets none.
- `wordpress` / `clickjacking_unprotected` at `http://wordpress.lab.test/wp-admin/install.php`: The installer page sends neither X-Frame-Options nor frame-ancestors.
- `wordpress` / `csp_missing` at `http://wordpress.lab.test/wp-admin/install.php`: The installer page sends no Content-Security-Policy.
- `wordpress` / `nosniff_missing` at `http://wordpress.lab.test/wp-admin/install.php`: The installer page sends no X-Content-Type-Options.

