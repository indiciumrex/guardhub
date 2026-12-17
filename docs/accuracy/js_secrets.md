# `js_secrets` accuracy

Lab source revision `8fc370f7e49c`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 24 | 0 | 0 | 0 | 0 | 160 | 152 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `secret_in_javascript` | 22 | 0 | 0 |
| `test_secret_in_javascript` | 2 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (24)

- `ks-github` / `secret_in_javascript` at `https://ks-github.lab.test/static/app.js#github_pat`: gitleaks v8.21.2 default rules (local lab run 2026-11-23): github-pat in /static/app.js line 1 (the planted GitHub personal access token).
- `ks-inline` / `secret_in_javascript` at `https://ks-inline.lab.test/#stripe_live_secret`: gitleaks v8.21.2 default rules (local lab run 2026-11-23): stripe-access-token, sk_live_ prefix, in the home page's inline script (line 2).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#age_secret_key`: gitleaks v8.21.2 default rule age-secret-key in /static/app.js line 5 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#cohere_key`: gitleaks v8.21.2 default rule cohere-api-token in /static/app.js line 3 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#databricks_token`: gitleaks v8.21.2 default rule databricks-api-token in /static/app.js line 11 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#doppler_token`: gitleaks v8.21.2 default rule doppler-api-token in /static/app.js line 6 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#dynatrace_token`: gitleaks v8.21.2 default rule dynatrace-api-token in /static/app.js line 16 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#grafana_token`: gitleaks v8.21.2 default rule grafana-service-account-token in /static/app.js line 13 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#huggingface_org_token`: gitleaks v8.21.2 default rule huggingface-organization-api-token in /static/app.js line 2 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#linear_key`: gitleaks v8.21.2 default rule linear-api-key in /static/app.js line 9 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#onepassword_service_token`: gitleaks v8.21.2 default rule 1password-service-account-token in /static/app.js line 4 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#planetscale_token`: gitleaks v8.21.2 default rule planetscale-api-token in /static/app.js line 12 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#postman_key`: gitleaks v8.21.2 default rule postman-api-token in /static/app.js line 7 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#prefect_key`: gitleaks v8.21.2 default rule prefect-api-token in /static/app.js line 14 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#pulumi_token`: gitleaks v8.21.2 default rule pulumi-api-token in /static/app.js line 8 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#rubygems_key`: gitleaks v8.21.2 default rule rubygems-api-token in /static/app.js line 15 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#square_token`: gitleaks v8.21.2 default rule square-access-token in /static/app.js line 10 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#terraform_cloud_token`: gitleaks v8.21.2 default rule hashicorp-tf-api-token in /static/app.js line 17 (the planted, generated value).
- `ks-kinds` / `secret_in_javascript` at `https://ks-kinds.lab.test/static/app.js#vault_token`: gitleaks v8.21.2 default rule vault-service-token in /static/app.js line 18 (the planted, generated value).
- `ks-privkey` / `secret_in_javascript` at `https://ks-privkey.lab.test/static/config.js#private_key`: gitleaks v8.21.2 default rules (local lab run 2026-11-23): private-key in /static/config.js (the planted RSA private key in a template literal).
- `ks-smap-gh` / `secret_in_javascript` at `https://ks-smap-gh.lab.test/static/app.min.js.map#github_pat`: gitleaks v8.21.2 default rules on the source the map reconstructs (lab run 2026-12-03): github-pat in ../src/auth.ts, which minification stripped from the delivered bundle.
- `ks-smap-live` / `secret_in_javascript` at `https://ks-smap-live.lab.test/static/app.min.js.map#stripe_live_secret`: gitleaks v8.21.2 default rules on the source the map reconstructs (lab run 2026-12-03): stripe-access-token, sk_live_ prefix, in ../src/config.ts.
- `ks-smap-test` / `test_secret_in_javascript` at `https://ks-smap-test.lab.test/static/app.min.js.map#stripe_test_secret`: gitleaks v8.21.2 default rules on the source the map reconstructs (lab run 2026-12-03): stripe-access-token, sk_test_ prefix, in ../src/pay.ts.
- `ks-testkey` / `test_secret_in_javascript` at `https://ks-testkey.lab.test/static/pay.js#stripe_test_secret`: gitleaks v8.21.2 default rules (local lab run 2026-11-23): stripe-access-token, sk_test_ prefix, in /static/pay.js line 1.

