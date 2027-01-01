# `header_quality` accuracy

Lab source revision `1071d20f58f4`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 114 | 0 | 0 | 0 | 0 | 345 | 283 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `cookie_response_cacheable` | 1 | 0 | 0 |
| `coop_invalid` | 2 | 0 | 0 |
| `coop_missing` | 31 | 0 | 0 |
| `corp_invalid` | 1 | 0 | 0 |
| `cors_any_origin_with_credentials` | 2 | 0 | 0 |
| `cors_http_origin_with_credentials` | 1 | 0 | 0 |
| `cors_lookalike_origin_with_credentials` | 2 | 0 | 0 |
| `cors_null_origin_with_credentials` | 1 | 0 | 0 |
| `cors_subdomain_with_credentials` | 1 | 0 | 0 |
| `csp_base_uri_missing` | 1 | 0 | 0 |
| `csp_ineffective` | 7 | 0 | 0 |
| `csp_nonce_reused` | 4 | 0 | 0 |
| `csp_nonce_short` | 4 | 0 | 0 |
| `csp_object_src_unrestricted` | 5 | 0 | 0 |
| `csp_strict_dynamic_without_nonce` | 2 | 0 | 0 |
| `csp_trusted_types_missing` | 10 | 0 | 0 |
| `csp_unsafe_eval` | 2 | 0 | 0 |
| `permissions_policy_missing` | 33 | 0 | 0 |
| `referrer_policy_unsafe_url` | 2 | 0 | 0 |
| `xfo_ineffective` | 2 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (114)

- `airflow` / `coop_missing` at `http://airflow.lab.test:8080/login/?next=http://airflow.lab.test:8080/home`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://airflow.lab.test:8080/login/?next=http://airflow.lab.test:8080/home without a Cross-Origin-Opener-Policy header, as Airflow ships.
- `airflow` / `permissions_policy_missing` at `http://airflow.lab.test:8080/login/?next=http://airflow.lab.test:8080/home`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://airflow.lab.test:8080/login/?next=http://airflow.lab.test:8080/home without a Permissions-Policy header, as Airflow ships.
- `cw-joomla` / `coop_invalid` at `https://cw-joomla.lab.test/`: nginx (good_headers.inc) and Joomla both send Cross-Origin-Opener-Policy: same-origin. Browsers read the repeated header as one value, "same-origin, same-origin", which does not parse, so COOP isolates nothing. The headers oracle (WHATWG fetch's joined header) agrees.
- `drupal` / `coop_missing` at `http://drupal.lab.test/core/install.php`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://drupal.lab.test/core/install.php without a Cross-Origin-Opener-Policy header, as the app ships.
- `drupal` / `permissions_policy_missing` at `http://drupal.lab.test/core/install.php`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://drupal.lab.test/core/install.php without a Permissions-Policy header, as the app ships.
- `dvwa` / `coop_missing` at `http://dvwa.lab.test/login.php`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://dvwa.lab.test/login.php without a Cross-Origin-Opener-Policy header, as the app ships.
- `dvwa` / `permissions_policy_missing` at `http://dvwa.lab.test/login.php`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://dvwa.lab.test/login.php without a Permissions-Policy header, as the app ships.
- `grafana` / `coop_missing` at `http://grafana.lab.test:3000/login`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://grafana.lab.test:3000/login without a Cross-Origin-Opener-Policy header, as the app ships.
- `grafana` / `permissions_policy_missing` at `http://grafana.lab.test:3000/login`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://grafana.lab.test:3000/login without a Permissions-Policy header, as the app ships.
- `hh-cors-cred` / `cors_any_origin_with_credentials` at `http://hh-cors-cred.lab.test/`: Origin https://guardhub-cors-check.invalid is echoed in Access-Control-Allow-Origin with Allow-Credentials: true.
- `hh-cors-null` / `cors_null_origin_with_credentials` at `http://hh-cors-null.lab.test/`: Origin null gets Access-Control-Allow-Origin: null + Allow-Credentials: true; other origins are not echoed.
- `hh-corshttp` / `cors_http_origin_with_credentials` at `https://hh-corshttp.lab.test/`: http://hh-corshttp.lab.test is echoed with Allow-Credentials: true on this https site (map ^https?://...$); nothing else is. The headers oracle asks the same origin itself.
- `hh-corsprefix` / `cors_lookalike_origin_with_credentials` at `https://hh-corsprefix.lab.test/`: Origin https://guardhub-cors-checkhh-corsprefix.lab.test passes the map's unanchored hh-corsprefix\\.lab\\.test$ and is echoed with Allow-Credentials: true; the headers oracle's own look-alike (https://guardhub-oraclehh-corsprefix.lab.test) too.
- `hh-corssub` / `cors_subdomain_with_credentials` at `https://hh-corssub.lab.test/`: Any https subdomain (https://guardhub-cors-check.hh-corssub.lab.test) is echoed with Allow-Credentials: true; look-alikes and http:// are not (anchored map). The headers oracle's own subdomain origin agrees.
- `hh-corssuffix` / `cors_lookalike_origin_with_credentials` at `https://hh-corssuffix.lab.test/`: Origin https://hh-corssuffix.lab.test.guardhub-cors-check.invalid passes the map's unanchored ^https://hh-corssuffix\\.lab\\.test and is echoed with Allow-Credentials: true; the headers oracle's own look-alike (https://hh-corssuffix.lab.test.guardhub-oracle.invalid) too.
- `hh-csp-strict` / `csp_trusted_types_missing` at `http://hh-csp-strict.lab.test/`: The headers oracle (independent raw CSP3 parse) confirms this nonce-based strict policy has no `require-trusted-types-for 'script'`; scanner and oracle agree (clean.lab.test, hq-tt: negative).
- `hh-csp-weak` / `csp_ineffective` at `http://hh-csp-weak.lab.test/`: script-src 'self' 'unsafe-inline' https: with no nonce/hash and no strict-dynamic.
- `hh-cspwild` / `csp_ineffective` at `https://hh-cspwild.lab.test/`: script-src 'self' https://* lets any https host's script run; CSP Evaluator flags the wildcard (checkWildcards) in the effective script-src.
- `hh-referrer` / `referrer_policy_unsafe_url` at `http://hh-referrer.lab.test/`: Referrer-Policy: unsafe-url (the only policy token).
- `hh-refmetabad` / `referrer_policy_unsafe_url` at `https://hh-refmetabad.lab.test/`: The header says strict-origin-when-cross-origin, but <meta name="referrer" content="unsafe-url"> in the page replaces it (HTML standard); the headers oracle reads the meta with parse5.
- `hh-sdinline` / `csp_strict_dynamic_without_nonce` at `https://hh-sdinline.lab.test/`: 'strict-dynamic' with no nonce or hash: CSP Evaluator's checkStrictDynamicNotStandalone flags it (no script runs in CSP3 browsers).
- `hh-xfo-allowfrom` / `xfo_ineffective` at `http://hh-xfo-allowfrom.lab.test/`: X-Frame-Options: ALLOW-FROM https://partner.lab.test, CSP default-src 'self' without frame-ancestors.
- `hh-xfoallowall` / `xfo_ineffective` at `https://hh-xfoallowall.lab.test/`: X-Frame-Options: ALLOWALL and no frame-ancestors: by the HTML standard's processing only deny/sameorigin protect, so the page can be framed (headers oracle, written from the standard).
- `hq-cache` / `cookie_response_cacheable` at `https://hq-cache.lab.test/#set-cookie=__Host-sid`: Oracle fetch of / (lab run 2026-11-22): Set-Cookie __Host-sid with Cache-Control 'public, max-age=600' and no private/no-store/no-cache (RFC 9111 §5.2.2: shared caches may store it).
- `hq-coopbad` / `coop_invalid` at `https://hq-coopbad.lab.test/`: The headers oracle reads the fetched COOP value: same-origin-only is not one of the HTML standard's four values, so browsers apply unsafe-none (hq-isook: same-origin with a report-to parameter, negative).
- `hq-corpbad` / `corp_invalid` at `https://hq-corpbad.lab.test/`: Mozilla HTTP Observatory 1.4.8 cross-origin-resource-policy test: corp-header-invalid (hq-isook: cross-origin, corp-implemented-with-cross-origin, negative).
- `hq-eval` / `csp_unsafe_eval` at `https://hq-eval.lab.test/`: Mozilla HTTP Observatory (@mdn/mdn-http-observatory 1.4.8, lab run 2026-11-22): content-security-policy result csp-implemented-with-unsafe-eval, policy.unsafeEval=true (clean.lab.test: false).
- `hq-nonce` / `csp_base_uri_missing` at `https://hq-nonce.lab.test/`: Google CSP Evaluator (csp_evaluator 1.1.8 checkMultipleMissingBaseUriDirective, lab run 2026-11-22): missing base-uri finding for the nonce policy (clean.lab.test: none).
- `hq-nonce` / `csp_trusted_types_missing` at `https://hq-nonce.lab.test/`: The headers oracle (independent raw CSP3 parse) confirms this strict nonce + strict-dynamic policy has no `require-trusted-types-for 'script'`, so an injected DOM sink can still run (clean.lab.test and hq-tt.lab.test, which do require Trusted Types, are negative).
- `hq-noncereuse` / `csp_nonce_reused` at `https://hq-noncereuse.lab.test/`: The headers oracle fetches the page twice itself and finds the same nonce in CSP Evaluator's parse of both answers' effective script-src (hq-nonce, hq-tt, hq-ttmiss: a new $request_id nonce each time, negative).
- `hq-nonceshort` / `csp_nonce_short` at `https://hq-nonceshort.lab.test/`: Google CSP Evaluator 1.1.8 checkNonceLength: NONCE_LENGTH ("Nonces should be at least 8 characters long"); the nonce changes per request, so csp_nonce_reused is negative.
- `hq-noperm` / `coop_missing` at `https://hq-noperm.lab.test/`: Oracle fetch of / (lab run 2026-11-22): HTML 200 without a Cross-Origin-Opener-Policy header (clean.lab.test sends one).
- `hq-noperm` / `permissions_policy_missing` at `https://hq-noperm.lab.test/`: Oracle fetch of / (guardhub-lab oracle, node fetch, lab run 2026-11-22): HTML 200 without a Permissions-Policy header (clean.lab.test sends one).
- `hq-object` / `csp_object_src_unrestricted` at `https://hq-object.lab.test/`: Mozilla HTTP Observatory (@mdn/mdn-http-observatory 1.4.8, lab run 2026-11-22): policy.unsafeObjects=true (clean.lab.test: false).
- `hq-sdalone` / `csp_strict_dynamic_without_nonce` at `https://hq-sdalone.lab.test/`: Google CSP Evaluator 1.1.8 checkStrictDynamicNotStandalone: "'strict-dynamic' without a CSP nonce/hash will block all scripts" (hq-nonce: nonce present, negative).
- `hq-ttmiss` / `csp_trusted_types_missing` at `https://hq-ttmiss.lab.test/`: The headers oracle (independent raw CSP3 parse) confirms a strict nonce policy with base-uri set but no `require-trusted-types-for 'script'`: the lone finding here isolates Trusted Types from base-uri (clean.lab.test: none).
- `juice-shop` / `coop_missing` at `http://juice-shop.lab.test:3000/`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://juice-shop.lab.test:3000/ without a Cross-Origin-Opener-Policy header, as the app ships.
- `juice-shop` / `permissions_policy_missing` at `http://juice-shop.lab.test:3000/`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://juice-shop.lab.test:3000/ without a Permissions-Policy header, as the app ships.
- `jupyter-open` / `coop_missing` at `http://jupyter-open.lab.test:8888/lab?`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://jupyter-open.lab.test:8888/lab? without a Cross-Origin-Opener-Policy header, as Jupyter ships.
- `jupyter-open` / `csp_ineffective` at `http://jupyter-open.lab.test:8888/lab?`: Jupyter Server's only CSP is "frame-ancestors 'self'; report-uri /api/security/csp-report": no script-src or default-src, so injected inline scripts would run. Mozilla HTTP Observatory 1.4.8 on the same response (local run, 2026-12-05): csp-implemented-with-unsafe-inline.
- `jupyter-open` / `csp_object_src_unrestricted` at `http://jupyter-open.lab.test:8888/lab?`: Mozilla HTTP Observatory 1.4.8 (the header oracle with its port fix, local run against the image's exact jupyter_server 2.21.1 / jupyterlab 4.6.6, 2026-12-05): policy.unsafeObjects=true for "frame-ancestors 'self'; report-uri /api/security/csp-report" (no object-src, no default-src). CI's header-truth run could not say: Observatory's scan() dropped the port and read :80 ("The site seems to be down").
- `jupyter-open` / `permissions_policy_missing` at `http://jupyter-open.lab.test:8888/lab?`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://jupyter-open.lab.test:8888/lab? without a Permissions-Policy header, as Jupyter ships.
- `jupyter-pw` / `coop_missing` at `http://jupyter-pw.lab.test:8888/login?next=%2Flab%3F`: Same image, version and login page as jupyter-token, whose header oracle run (CI header-truth, 2026-12) observed this; header-truth checks this target itself in CI: HTML 200 at http://jupyter-pw.lab.test:8888/login?next=%2Flab without a Cross-Origin-Opener-Policy header, as Jupyter ships.
- `jupyter-pw` / `csp_ineffective` at `http://jupyter-pw.lab.test:8888/login?next=%2Flab%3F`: Jupyter Server's only CSP is "frame-ancestors 'self'; report-uri /api/security/csp-report": no script-src or default-src, so injected inline scripts would run. Mozilla HTTP Observatory 1.4.8 on the same response (local run, 2026-12-05): csp-implemented-with-unsafe-inline.
- `jupyter-pw` / `csp_object_src_unrestricted` at `http://jupyter-pw.lab.test:8888/login?next=%2Flab%3F`: Mozilla HTTP Observatory 1.4.8 (the header oracle with its port fix, local run against the image's exact jupyter_server 2.21.1 / jupyterlab 4.6.6, 2026-12-05): policy.unsafeObjects=true for "frame-ancestors 'self'; report-uri /api/security/csp-report" on the login page. CI's header-truth run could not say: Observatory's scan() dropped the port and read :80 ("The site seems to be down").
- `jupyter-pw` / `permissions_policy_missing` at `http://jupyter-pw.lab.test:8888/login?next=%2Flab%3F`: Same image, version and login page as jupyter-token, whose header oracle run (CI header-truth, 2026-12) observed this; header-truth checks this target itself in CI: HTML 200 at http://jupyter-pw.lab.test:8888/login?next=%2Flab without a Permissions-Policy header, as Jupyter ships.
- `jupyter-token` / `coop_missing` at `http://jupyter-token.lab.test:8888/login?next=%2Flab%3F`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://jupyter-token.lab.test:8888/login?next=%2Flab without a Cross-Origin-Opener-Policy header, as Jupyter ships.
- `jupyter-token` / `csp_ineffective` at `http://jupyter-token.lab.test:8888/login?next=%2Flab%3F`: Jupyter Server's only CSP is "frame-ancestors 'self'; report-uri /api/security/csp-report": no script-src or default-src, so injected inline scripts would run. Mozilla HTTP Observatory 1.4.8 on the same response (local run, 2026-12-05): csp-implemented-with-unsafe-inline.
- `jupyter-token` / `csp_object_src_unrestricted` at `http://jupyter-token.lab.test:8888/login?next=%2Flab%3F`: Mozilla HTTP Observatory 1.4.8 (the header oracle with its port fix, local run against the image's exact jupyter_server 2.21.1 / jupyterlab 4.6.6, 2026-12-05): policy.unsafeObjects=true for "frame-ancestors 'self'; report-uri /api/security/csp-report" on the login page. CI's header-truth run could not say: Observatory's scan() dropped the port and read :80 ("The site seems to be down").
- `jupyter-token` / `permissions_policy_missing` at `http://jupyter-token.lab.test:8888/login?next=%2Flab%3F`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://jupyter-token.lab.test:8888/login?next=%2Flab without a Permissions-Policy header, as Jupyter ships.
- `ks-baas-inline` / `csp_nonce_reused` at `https://ks-baas-inline.lab.test/`: The headers oracle fetches the page twice and finds the same fixed nonce (ghlab7x, ks.conf) in CSP Evaluator's parse of both answers' script-src: a nonce known in advance protects nothing.
- `ks-baas-inline` / `csp_nonce_short` at `https://ks-baas-inline.lab.test/`: Google CSP Evaluator 1.1.8 checkNonceLength: NONCE_LENGTH, the 7-character nonce ghlab7x is under its 8-character minimum.
- `ks-baas-inline` / `csp_trusted_types_missing` at `https://ks-baas-inline.lab.test/`: The headers oracle (independent raw CSP3 parse) confirms this nonce-based strict policy has no `require-trusted-types-for 'script'`; scanner and oracle agree (clean.lab.test, hq-tt: negative).
- `ks-inline` / `csp_nonce_reused` at `https://ks-inline.lab.test/`: The headers oracle fetches the page twice and finds the same fixed nonce (ghlab7x, ks.conf) in CSP Evaluator's parse of both answers' script-src: a nonce known in advance protects nothing.
- `ks-inline` / `csp_nonce_short` at `https://ks-inline.lab.test/`: Google CSP Evaluator 1.1.8 checkNonceLength: NONCE_LENGTH, the 7-character nonce ghlab7x is under its 8-character minimum.
- `ks-inline` / `csp_trusted_types_missing` at `https://ks-inline.lab.test/`: The headers oracle (independent raw CSP3 parse) confirms this nonce-based strict policy has no `require-trusted-types-for 'script'`; scanner and oracle agree (clean.lab.test, hq-tt: negative).
- `ks-public` / `csp_nonce_reused` at `https://ks-public.lab.test/`: The headers oracle fetches the page twice and finds the same fixed nonce (ghlab7x, ks.conf) in CSP Evaluator's parse of both answers' script-src: a nonce known in advance protects nothing.
- `ks-public` / `csp_nonce_short` at `https://ks-public.lab.test/`: Google CSP Evaluator 1.1.8 checkNonceLength: NONCE_LENGTH, the 7-character nonce ghlab7x is under its 8-character minimum.
- `ks-public` / `csp_trusted_types_missing` at `https://ks-public.lab.test/`: The headers oracle (independent raw CSP3 parse) confirms this nonce-based strict policy has no `require-trusted-types-for 'script'`; scanner and oracle agree (clean.lab.test, hq-tt: negative).
- `leaky` / `coop_missing` at `http://leaky.lab.test/`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://leaky.lab.test/ without a Cross-Origin-Opener-Policy header, as the app ships.
- `leaky` / `permissions_policy_missing` at `http://leaky.lab.test/`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://leaky.lab.test/ without a Permissions-Policy header, as the app ships.
- `mongo-express` / `coop_missing` at `http://mongo-express.lab.test:8081/`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://mongo-express.lab.test:8081/ without a Cross-Origin-Opener-Policy header, as the image ships.
- `mongo-express` / `permissions_policy_missing` at `http://mongo-express.lab.test:8081/`: Header oracle (CI header-truth, 2026-12): HTML 200 at http://mongo-express.lab.test:8081/ without a Permissions-Policy header, as the image ships.
- `oa-adminer` / `coop_missing` at `http://oa-adminer.lab.test:8080/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): Adminer's login page sends no Cross-Origin-Opener-Policy.
- `oa-adminer` / `csp_trusted_types_missing` at `http://oa-adminer.lab.test:8080/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): Adminer's login page's CSP has no require-trusted-types-for 'script'.
- `oa-adminer` / `permissions_policy_missing` at `http://oa-adminer.lab.test:8080/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): Adminer's login page sends no Permissions-Policy.
- `oa-consul` / `coop_missing` at `http://oa-consul.lab.test:8500/ui/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): /ui/ sends no Cross-Origin-Opener-Policy.
- `oa-consul` / `permissions_policy_missing` at `http://oa-consul.lab.test:8500/ui/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): /ui/ sends no Permissions-Policy.
- `oa-flink` / `coop_missing` at `http://oa-flink.lab.test:8081/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Cross-Origin-Opener-Policy.
- `oa-flink` / `permissions_policy_missing` at `http://oa-flink.lab.test:8081/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Permissions-Policy.
- `oa-httpd` / `coop_missing` at `http://oa-httpd.lab.test/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Cross-Origin-Opener-Policy.
- `oa-httpd` / `permissions_policy_missing` at `http://oa-httpd.lab.test/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Permissions-Policy.
- `oa-jaeger` / `coop_missing` at `http://oa-jaeger.lab.test:16686/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Cross-Origin-Opener-Policy.
- `oa-jaeger` / `permissions_policy_missing` at `http://oa-jaeger.lab.test:16686/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Permissions-Policy.
- `oa-jenkins` / `permissions_policy_missing` at `http://oa-jenkins.lab.test:8080/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Permissions-Policy.
- `oa-kafkaui` / `coop_missing` at `http://oa-kafkaui.lab.test:8080/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Cross-Origin-Opener-Policy.
- `oa-kafkaui` / `cors_any_origin_with_credentials` at `http://oa-kafkaui.lab.test:8080/`: Kafbat UI's global CORS configuration reflects any Origin with Access-Control-Allow-Credentials: true; the header oracle's cors line (CI header-truth run 51599506273, Origin https://guardhub-oracle-origin.example) shows it: allow-origin echoed, allow-credentials=true.
- `oa-kafkaui` / `permissions_policy_missing` at `http://oa-kafkaui.lab.test:8080/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Permissions-Policy.
- `oa-mailpit` / `coop_missing` at `http://oa-mailpit.lab.test:8025/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Cross-Origin-Opener-Policy.
- `oa-mailpit` / `csp_trusted_types_missing` at `http://oa-mailpit.lab.test:8025/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page's CSP has no require-trusted-types-for 'script'.
- `oa-mailpit` / `permissions_policy_missing` at `http://oa-mailpit.lab.test:8025/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Permissions-Policy.
- `oa-nginxstatus` / `coop_missing` at `http://oa-nginxstatus.lab.test/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Cross-Origin-Opener-Policy.
- `oa-nginxstatus` / `permissions_policy_missing` at `http://oa-nginxstatus.lab.test/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Permissions-Policy.
- `oa-nodered` / `coop_missing` at `http://oa-nodered.lab.test:1880/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Cross-Origin-Opener-Policy.
- `oa-nodered` / `permissions_policy_missing` at `http://oa-nodered.lab.test:1880/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Permissions-Policy.
- `oa-nomad` / `coop_missing` at `http://oa-nomad.lab.test:4646/ui/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): /ui/ sends no Cross-Origin-Opener-Policy.
- `oa-nomad` / `permissions_policy_missing` at `http://oa-nomad.lab.test:4646/ui/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): /ui/ sends no Permissions-Policy.
- `oa-pgadmin` / `csp_trusted_types_missing` at `http://oa-pgadmin.lab.test/login?next=/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): /login's CSP has no require-trusted-types-for 'script'.
- `oa-pgadmin` / `permissions_policy_missing` at `http://oa-pgadmin.lab.test/login?next=/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): /login sends no Permissions-Policy.
- `oa-prometheus` / `coop_missing` at `http://oa-prometheus.lab.test:9090/query`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): /query sends no Cross-Origin-Opener-Policy.
- `oa-prometheus` / `permissions_policy_missing` at `http://oa-prometheus.lab.test:9090/query`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): /query sends no Permissions-Policy.
- `oa-pushgateway` / `coop_missing` at `http://oa-pushgateway.lab.test:9091/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Cross-Origin-Opener-Policy.
- `oa-pushgateway` / `permissions_policy_missing` at `http://oa-pushgateway.lab.test:9091/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Permissions-Policy.
- `oa-rediscommander` / `permissions_policy_missing` at `http://oa-rediscommander.lab.test:8081/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Permissions-Policy.
- `oa-solr` / `coop_missing` at `http://oa-solr.lab.test:8983/solr/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): /solr/ sends no Cross-Origin-Opener-Policy.
- `oa-solr` / `permissions_policy_missing` at `http://oa-solr.lab.test:8983/solr/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): /solr/ sends no Permissions-Policy.
- `oa-tomcat` / `coop_missing` at `http://oa-tomcat.lab.test:8080/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Cross-Origin-Opener-Policy.
- `oa-tomcat` / `permissions_policy_missing` at `http://oa-tomcat.lab.test:8080/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): the root page sends no Permissions-Policy.
- `oa-traefik` / `coop_missing` at `http://oa-traefik.lab.test:8080/dashboard/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): /dashboard/ sends no Cross-Origin-Opener-Policy.
- `oa-traefik` / `csp_ineffective` at `http://oa-traefik.lab.test:8080/dashboard/`: The dashboard's whole CSP is "frame-src 'self' https://traefik.io https://*.traefik.io": no default-src or script-src, so it restricts no script (header oracle raw header line and Observatory, CI header-truth run 51599506273: csp-implemented-with-unsafe-inline).
- `oa-traefik` / `csp_object_src_unrestricted` at `http://oa-traefik.lab.test:8080/dashboard/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): /dashboard/'s CSP leaves object-src open (Observatory: unsafeObjects=true).
- `oa-traefik` / `permissions_policy_missing` at `http://oa-traefik.lab.test:8080/dashboard/`: Header oracle (Mozilla HTTP Observatory, CI header-truth run 51557793649, 2026-12-24): /dashboard/ sends no Permissions-Policy.
- `phpmyadmin` / `coop_missing` at `http://phpmyadmin.lab.test/`: Header oracle (CI header-truth run 45052035543, 2026-11-22): HTML 200 at http://phpmyadmin.lab.test/ without a Cross-Origin-Opener-Policy header, as the app ships.
- `phpmyadmin` / `csp_ineffective` at `http://phpmyadmin.lab.test/`: Its CSP has script-src 'self' 'unsafe-inline' 'unsafe-eval' with no nonce or hash: injected inline scripts would run.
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

