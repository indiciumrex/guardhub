# `http_hardening` accuracy

Lab source revision `03b649279c35`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 18 | 0 | 0 | 0 | 0 | 343 | 325 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `cors_any_origin_with_credentials` | 2 | 0 | 0 |
| `cors_http_origin_with_credentials` | 1 | 0 | 0 |
| `cors_lookalike_origin_with_credentials` | 2 | 0 | 0 |
| `cors_null_origin_with_credentials` | 1 | 0 | 0 |
| `cors_subdomain_with_credentials` | 1 | 0 | 0 |
| `csp_ineffective` | 7 | 0 | 0 |
| `referrer_policy_unsafe_url` | 2 | 0 | 0 |
| `xfo_ineffective` | 2 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (18)

- `hh-cors-cred` / `cors_any_origin_with_credentials` at `http://hh-cors-cred.lab.test/`: Origin https://guardhub-cors-check.invalid is echoed in Access-Control-Allow-Origin with Allow-Credentials: true.
- `hh-cors-null` / `cors_null_origin_with_credentials` at `http://hh-cors-null.lab.test/`: Origin null gets Access-Control-Allow-Origin: null + Allow-Credentials: true; other origins are not echoed.
- `hh-corshttp` / `cors_http_origin_with_credentials` at `https://hh-corshttp.lab.test/`: http://hh-corshttp.lab.test is echoed with Allow-Credentials: true on this https site (map ^https?://...$); nothing else is. The headers oracle asks the same origin itself.
- `hh-corsprefix` / `cors_lookalike_origin_with_credentials` at `https://hh-corsprefix.lab.test/`: Origin https://guardhub-cors-checkhh-corsprefix.lab.test passes the map's unanchored hh-corsprefix\\.lab\\.test$ and is echoed with Allow-Credentials: true; the headers oracle's own look-alike (https://guardhub-oraclehh-corsprefix.lab.test) too.
- `hh-corssub` / `cors_subdomain_with_credentials` at `https://hh-corssub.lab.test/`: Any https subdomain (https://guardhub-cors-check.hh-corssub.lab.test) is echoed with Allow-Credentials: true; look-alikes and http:// are not (anchored map). The headers oracle's own subdomain origin agrees.
- `hh-corssuffix` / `cors_lookalike_origin_with_credentials` at `https://hh-corssuffix.lab.test/`: Origin https://hh-corssuffix.lab.test.guardhub-cors-check.invalid passes the map's unanchored ^https://hh-corssuffix\\.lab\\.test and is echoed with Allow-Credentials: true; the headers oracle's own look-alike (https://hh-corssuffix.lab.test.guardhub-oracle.invalid) too.
- `hh-csp-weak` / `csp_ineffective` at `http://hh-csp-weak.lab.test/`: script-src 'self' 'unsafe-inline' https: with no nonce/hash and no strict-dynamic.
- `hh-cspwild` / `csp_ineffective` at `https://hh-cspwild.lab.test/`: script-src 'self' https://* lets any https host's script run; CSP Evaluator flags the wildcard (checkWildcards) in the effective script-src.
- `hh-referrer` / `referrer_policy_unsafe_url` at `http://hh-referrer.lab.test/`: Referrer-Policy: unsafe-url (the only policy token).
- `hh-refmetabad` / `referrer_policy_unsafe_url` at `https://hh-refmetabad.lab.test/`: The header says strict-origin-when-cross-origin, but <meta name="referrer" content="unsafe-url"> in the page replaces it (HTML standard); the headers oracle reads the meta with parse5.
- `hh-xfo-allowfrom` / `xfo_ineffective` at `http://hh-xfo-allowfrom.lab.test/`: X-Frame-Options: ALLOW-FROM https://partner.lab.test, CSP default-src 'self' without frame-ancestors.
- `hh-xfoallowall` / `xfo_ineffective` at `https://hh-xfoallowall.lab.test/`: X-Frame-Options: ALLOWALL and no frame-ancestors: by the HTML standard's processing only deny/sameorigin protect, so the page can be framed (headers oracle, written from the standard).
- `jupyter-open` / `csp_ineffective` at `http://jupyter-open.lab.test:8888/lab?`: Jupyter Server's only CSP is "frame-ancestors 'self'; report-uri /api/security/csp-report": no script-src or default-src, so injected inline scripts would run. Mozilla HTTP Observatory 1.4.8 on the same response (local run, 2026-12-05): csp-implemented-with-unsafe-inline.
- `jupyter-pw` / `csp_ineffective` at `http://jupyter-pw.lab.test:8888/login?next=%2Flab%3F`: Jupyter Server's only CSP is "frame-ancestors 'self'; report-uri /api/security/csp-report": no script-src or default-src, so injected inline scripts would run. Mozilla HTTP Observatory 1.4.8 on the same response (local run, 2026-12-05): csp-implemented-with-unsafe-inline.
- `jupyter-token` / `csp_ineffective` at `http://jupyter-token.lab.test:8888/login?next=%2Flab%3F`: Jupyter Server's only CSP is "frame-ancestors 'self'; report-uri /api/security/csp-report": no script-src or default-src, so injected inline scripts would run. Mozilla HTTP Observatory 1.4.8 on the same response (local run, 2026-12-05): csp-implemented-with-unsafe-inline.
- `oa-kafkaui` / `cors_any_origin_with_credentials` at `http://oa-kafkaui.lab.test:8080/`: Kafbat UI's global CORS configuration reflects any Origin with Access-Control-Allow-Credentials: true; the header oracle's cors line (CI header-truth run 51599506273, Origin https://guardhub-oracle-origin.example) shows it: allow-origin echoed, allow-credentials=true.
- `oa-traefik` / `csp_ineffective` at `http://oa-traefik.lab.test:8080/dashboard/`: The dashboard's whole CSP is "frame-src 'self' https://traefik.io https://*.traefik.io": no default-src or script-src, so it restricts no script (header oracle raw header line and Observatory, CI header-truth run 51599506273: csp-implemented-with-unsafe-inline).
- `phpmyadmin` / `csp_ineffective` at `http://phpmyadmin.lab.test/`: Its CSP has script-src 'self' 'unsafe-inline' 'unsafe-eval' with no nonce or hash: injected inline scripts would run.

