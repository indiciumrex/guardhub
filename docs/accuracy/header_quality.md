# `header_quality` accuracy

Lab source revision `8d9d1816e9da`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 46 | 0 | 0 | 0 | 0 | 278 | 253 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `cookie_response_cacheable` | 1 | 0 | 0 |
| `coop_missing` | 16 | 0 | 0 |
| `csp_base_uri_missing` | 1 | 0 | 0 |
| `csp_object_src_unrestricted` | 4 | 0 | 0 |
| `csp_trusted_types_missing` | 7 | 0 | 0 |
| `csp_unsafe_eval` | 2 | 0 | 0 |
| `permissions_policy_missing` | 15 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (46)

- `airflow` / `coop_missing` at `http://airflow.lab.test:8080/login/?next=http://airflow.lab.test:8080/home`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://airflow.lab.test:8080/login/?next=http://airflow.lab.test:8080/home without a Cross-Origin-Opener-Policy header, as Airflow ships.
- `airflow` / `permissions_policy_missing` at `http://airflow.lab.test:8080/login/?next=http://airflow.lab.test:8080/home`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://airflow.lab.test:8080/login/?next=http://airflow.lab.test:8080/home without a Permissions-Policy header, as Airflow ships.
- `drupal` / `coop_missing` at `http://drupal.lab.test/core/install.php`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://drupal.lab.test/core/install.php without a Cross-Origin-Opener-Policy header, as the app ships.
- `drupal` / `permissions_policy_missing` at `http://drupal.lab.test/core/install.php`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://drupal.lab.test/core/install.php without a Permissions-Policy header, as the app ships.
- `dvwa` / `coop_missing` at `http://dvwa.lab.test/login.php`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://dvwa.lab.test/login.php without a Cross-Origin-Opener-Policy header, as the app ships.
- `dvwa` / `permissions_policy_missing` at `http://dvwa.lab.test/login.php`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://dvwa.lab.test/login.php without a Permissions-Policy header, as the app ships.
- `grafana` / `coop_missing` at `http://grafana.lab.test:3000/login`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://grafana.lab.test:3000/login without a Cross-Origin-Opener-Policy header, as the app ships.
- `grafana` / `permissions_policy_missing` at `http://grafana.lab.test:3000/login`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://grafana.lab.test:3000/login without a Permissions-Policy header, as the app ships.
- `hh-csp-strict` / `csp_trusted_types_missing` at `http://hh-csp-strict.lab.test/`: The headers oracle (independent raw CSP3 parse) confirms this nonce-based strict policy has no `require-trusted-types-for 'script'`; scanner and oracle agree (clean.lab.test, hq-tt: negative).
- `hq-cache` / `cookie_response_cacheable` at `https://hq-cache.lab.test/#set-cookie=__Host-sid`: Oracle fetch of / (lab run 2026-11-22): Set-Cookie __Host-sid with Cache-Control 'public, max-age=600' and no private/no-store/no-cache (RFC 9111 §5.2.2: shared caches may store it).
- `hq-eval` / `csp_unsafe_eval` at `https://hq-eval.lab.test/`: Mozilla HTTP Observatory (@mdn/mdn-http-observatory 1.4.8, lab run 2026-11-22): content-security-policy result csp-implemented-with-unsafe-eval, policy.unsafeEval=true (clean.lab.test: false).
- `hq-nonce` / `csp_base_uri_missing` at `https://hq-nonce.lab.test/`: Google CSP Evaluator (csp_evaluator 1.1.8 checkMultipleMissingBaseUriDirective, lab run 2026-11-22): missing base-uri finding for the nonce policy (clean.lab.test: none).
- `hq-nonce` / `csp_trusted_types_missing` at `https://hq-nonce.lab.test/`: The headers oracle (independent raw CSP3 parse) confirms this strict nonce + strict-dynamic policy has no `require-trusted-types-for 'script'`, so an injected DOM sink can still run (clean.lab.test and hq-tt.lab.test, which do require Trusted Types, are negative).
- `hq-noperm` / `coop_missing` at `https://hq-noperm.lab.test/`: Oracle fetch of / (lab run 2026-11-22): HTML 200 without a Cross-Origin-Opener-Policy header (clean.lab.test sends one).
- `hq-noperm` / `permissions_policy_missing` at `https://hq-noperm.lab.test/`: Oracle fetch of / (guardhub-lab oracle, node fetch, lab run 2026-11-22): HTML 200 without a Permissions-Policy header (clean.lab.test sends one).
- `hq-object` / `csp_object_src_unrestricted` at `https://hq-object.lab.test/`: Mozilla HTTP Observatory (@mdn/mdn-http-observatory 1.4.8, lab run 2026-11-22): policy.unsafeObjects=true (clean.lab.test: false).
- `hq-ttmiss` / `csp_trusted_types_missing` at `https://hq-ttmiss.lab.test/`: The headers oracle (independent raw CSP3 parse) confirms a strict nonce policy with base-uri set but no `require-trusted-types-for 'script'`: the lone finding here isolates Trusted Types from base-uri (clean.lab.test: none).
- `juice-shop` / `coop_missing` at `http://juice-shop.lab.test:3000/`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://juice-shop.lab.test:3000/ without a Cross-Origin-Opener-Policy header, as the app ships.
- `juice-shop` / `permissions_policy_missing` at `http://juice-shop.lab.test:3000/`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://juice-shop.lab.test:3000/ without a Permissions-Policy header, as the app ships.
- `jupyter-open` / `coop_missing` at `http://jupyter-open.lab.test:8888/lab?`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://jupyter-open.lab.test:8888/lab? without a Cross-Origin-Opener-Policy header, as Jupyter ships.
- `jupyter-open` / `csp_object_src_unrestricted` at `http://jupyter-open.lab.test:8888/lab?`: Mozilla HTTP Observatory 1.4.8 (the header oracle with its port fix, local run against the image's exact jupyter_server 2.21.1 / jupyterlab 4.6.6, 2026-12-05): policy.unsafeObjects=true for "frame-ancestors 'self'; report-uri /api/security/csp-report" (no object-src, no default-src). CI's header-truth run could not say: Observatory's scan() dropped the port and read :80 ("The site seems to be down").
- `jupyter-open` / `permissions_policy_missing` at `http://jupyter-open.lab.test:8888/lab?`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://jupyter-open.lab.test:8888/lab? without a Permissions-Policy header, as Jupyter ships.
- `jupyter-pw` / `coop_missing` at `http://jupyter-pw.lab.test:8888/login?next=%2Flab%3F`: Same image, version and login page as jupyter-token, whose header oracle run (CI header-truth, 2026-12) observed this; header-truth checks this target itself in CI: HTML 200 at http://jupyter-pw.lab.test:8888/login?next=%2Flab without a Cross-Origin-Opener-Policy header, as Jupyter ships.
- `jupyter-pw` / `csp_object_src_unrestricted` at `http://jupyter-pw.lab.test:8888/login?next=%2Flab%3F`: Mozilla HTTP Observatory 1.4.8 (the header oracle with its port fix, local run against the image's exact jupyter_server 2.21.1 / jupyterlab 4.6.6, 2026-12-05): policy.unsafeObjects=true for "frame-ancestors 'self'; report-uri /api/security/csp-report" on the login page. CI's header-truth run could not say: Observatory's scan() dropped the port and read :80 ("The site seems to be down").
- `jupyter-pw` / `permissions_policy_missing` at `http://jupyter-pw.lab.test:8888/login?next=%2Flab%3F`: Same image, version and login page as jupyter-token, whose header oracle run (CI header-truth, 2026-12) observed this; header-truth checks this target itself in CI: HTML 200 at http://jupyter-pw.lab.test:8888/login?next=%2Flab without a Permissions-Policy header, as Jupyter ships.
- `jupyter-token` / `coop_missing` at `http://jupyter-token.lab.test:8888/login?next=%2Flab%3F`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://jupyter-token.lab.test:8888/login?next=%2Flab without a Cross-Origin-Opener-Policy header, as Jupyter ships.
- `jupyter-token` / `csp_object_src_unrestricted` at `http://jupyter-token.lab.test:8888/login?next=%2Flab%3F`: Mozilla HTTP Observatory 1.4.8 (the header oracle with its port fix, local run against the image's exact jupyter_server 2.21.1 / jupyterlab 4.6.6, 2026-12-05): policy.unsafeObjects=true for "frame-ancestors 'self'; report-uri /api/security/csp-report" on the login page. CI's header-truth run could not say: Observatory's scan() dropped the port and read :80 ("The site seems to be down").
- `jupyter-token` / `permissions_policy_missing` at `http://jupyter-token.lab.test:8888/login?next=%2Flab%3F`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://jupyter-token.lab.test:8888/login?next=%2Flab without a Permissions-Policy header, as Jupyter ships.
- `ks-baas-inline` / `csp_trusted_types_missing` at `https://ks-baas-inline.lab.test/`: The headers oracle (independent raw CSP3 parse) confirms this nonce-based strict policy has no `require-trusted-types-for 'script'`; scanner and oracle agree (clean.lab.test, hq-tt: negative).
- `ks-inline` / `csp_trusted_types_missing` at `https://ks-inline.lab.test/`: The headers oracle (independent raw CSP3 parse) confirms this nonce-based strict policy has no `require-trusted-types-for 'script'`; scanner and oracle agree (clean.lab.test, hq-tt: negative).
- `ks-public` / `csp_trusted_types_missing` at `https://ks-public.lab.test/`: The headers oracle (independent raw CSP3 parse) confirms this nonce-based strict policy has no `require-trusted-types-for 'script'`; scanner and oracle agree (clean.lab.test, hq-tt: negative).
- `leaky` / `coop_missing` at `http://leaky.lab.test/`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://leaky.lab.test/ without a Cross-Origin-Opener-Policy header, as the app ships.
- `leaky` / `permissions_policy_missing` at `http://leaky.lab.test/`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://leaky.lab.test/ without a Permissions-Policy header, as the app ships.
- `mongo-express` / `coop_missing` at `http://mongo-express.lab.test:8081/`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://mongo-express.lab.test:8081/ without a Cross-Origin-Opener-Policy header, as the image ships.
- `mongo-express` / `permissions_policy_missing` at `http://mongo-express.lab.test:8081/`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://mongo-express.lab.test:8081/ without a Permissions-Policy header, as the image ships.
- `phpmyadmin` / `coop_missing` at `http://phpmyadmin.lab.test/`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://phpmyadmin.lab.test/ without a Cross-Origin-Opener-Policy header, as the app ships.
- `phpmyadmin` / `csp_unsafe_eval` at `http://phpmyadmin.lab.test/`: Mozilla HTTP Observatory 1.4.8 (CI header-truth run 45052035543, 2026-11-22): policy.unsafeEval=true (script-src 'self' 'unsafe-inline' 'unsafe-eval').
- `phpmyadmin` / `permissions_policy_missing` at `http://phpmyadmin.lab.test/`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://phpmyadmin.lab.test/ without a Permissions-Policy header, as the app ships.
- `portainer` / `coop_missing` at `http://portainer.lab.test:9000/timeout.html`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://portainer.lab.test:9000/ without a Cross-Origin-Opener-Policy header (it does send Permissions-Policy). Once the 5-minute admin-initialisation window passes, / redirects to /timeout.html (api/http/handler/file/handler.go), served by the same handler with the same headers; the scanner reads that page.
- `rabbitmq` / `coop_missing` at `http://rabbitmq.lab.test:15672/`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://rabbitmq.lab.test:15672/ without a Cross-Origin-Opener-Policy header, as the image ships.
- `rabbitmq` / `permissions_policy_missing` at `http://rabbitmq.lab.test:15672/`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://rabbitmq.lab.test:15672/ without a Permissions-Policy header, as the image ships.
- `spark` / `coop_missing` at `http://spark.lab.test:8080/`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://spark.lab.test:8080/ without a Cross-Origin-Opener-Policy header, as Spark ships.
- `spark` / `csp_trusted_types_missing` at `http://spark.lab.test:8080/`: Header oracle (CI header-truth, 2026-12): the CSP's script policy is nonce-based without require-trusted-types-for 'script'. Spark 4.3.0's HttpSecurityFilter sends "default-src 'self'; script-src 'self' 'nonce-...'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'".
- `spark` / `permissions_policy_missing` at `http://spark.lab.test:8080/`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://spark.lab.test:8080/ without a Permissions-Policy header, as Spark ships.
- `wordpress` / `coop_missing` at `http://wordpress.lab.test/wp-admin/install.php`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://wordpress.lab.test/wp-admin/install.php without a Cross-Origin-Opener-Policy header, as the app ships.
- `wordpress` / `permissions_policy_missing` at `http://wordpress.lab.test/wp-admin/install.php`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://wordpress.lab.test/wp-admin/install.php without a Permissions-Policy header, as the app ships.

