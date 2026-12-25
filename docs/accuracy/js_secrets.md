# `js_secrets` accuracy

Lab source revision `8e31b35857b3`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 64 | 0 | 0 | 0 | 0 | 307 | 298 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `secret_in_javascript` | 56 | 0 | 0 |
| `test_secret_in_javascript` | 8 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (64)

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
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#adobe_client_secret`: gitleaks v8.21.2 default rule adobe-client-secret in /static/app.js line 2 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#authress_key`: gitleaks v8.21.2 default rule authress-service-client-access-key in /static/app.js line 3 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#azure_ad_client_secret`: gitleaks v8.21.2 default rule azure-ad-client-secret in /static/app.js line 4 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#brevo_key`: gitleaks v8.21.2 default rule sendinblue-api-token in /static/app.js line 24 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#clojars_token`: gitleaks v8.21.2 default rule clojars-api-token in /static/app.js line 5 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#cloudflare_origin_ca_key`: gitleaks v8.21.2 default rule cloudflare-origin-ca-key in /static/app.js line 6 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#defined_networking_token`: gitleaks v8.21.2 default rule defined-networking-api-token in /static/app.js line 32 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#digitalocean_token`: gitleaks v8.21.2 default rule digitalocean-refresh-token in /static/app.js line 35 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#duffel_live_token`: gitleaks v8.21.2 default rule duffel-api-token in /static/app.js line 7 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#easypost_key`: gitleaks v8.21.2 default rule easypost-api-token in /static/app.js line 8 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#flyio_token`: gitleaks v8.21.2 default rule flyio-access-token in /static/app.js line 9 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#frameio_token`: gitleaks v8.21.2 default rule frameio-api-token in /static/app.js line 10 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#gitlab_token`: gitleaks v8.21.2 default rule gitlab-ptt in /static/app.js line 11 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#gocardless_token`: gitleaks v8.21.2 default rule gocardless-api-token in /static/app.js line 33 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#grafana_api_key`: gitleaks v8.21.2 default rule grafana-api-key in /static/app.js line 12 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#harness_key`: gitleaks v8.21.2 default rule harness-api-key in /static/app.js line 13 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#infracost_token`: gitleaks v8.21.2 default rule infracost-api-token in /static/app.js line 14 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#intra42_secret`: gitleaks v8.21.2 default rule intra42-client-secret in /static/app.js line 15 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#lob_live_key`: gitleaks v8.21.2 default rule lob-api-key in /static/app.js line 34 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#mailgun_key`: gitleaks v8.21.2 default rule mailgun-private-api-token in /static/app.js line 16 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#newrelic_key`: gitleaks v8.21.2 default rule new-relic-user-api-key in /static/app.js line 18 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#octopus_deploy_key`: gitleaks v8.21.2 default rule octopus-deploy-api-key in /static/app.js line 19 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#openshift_token`: gitleaks v8.21.2 default rule openshift-user-token in /static/app.js line 20 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#plaid_access_token`: gitleaks v8.21.2 default rule plaid-api-token in /static/app.js line 21 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#readme_key`: gitleaks v8.21.2 default rule readme-api-token in /static/app.js line 22 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#scalingo_token`: gitleaks v8.21.2 default rule scalingo-api-token in /static/app.js line 23 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#shippo_live_token`: gitleaks v8.21.2 default rule shippo-api-token in /static/app.js line 25 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#sidekiq_credentials`: gitleaks v8.21.2 default rule sidekiq-sensitive-url in /static/app.js line 26 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#slack_config_token`: gitleaks v8.21.2 default rule slack-config-access-token in /static/app.js line 27 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#teams_webhook`: gitleaks v8.21.2 default rule microsoft-teams-webhook in /static/app.js line 17 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#twilio_key`: gitleaks v8.21.2 default rule twilio-api-key in /static/app.js line 28 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#typeform_token`: gitleaks v8.21.2 default rule typeform-api-token in /static/app.js line 29 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#vault_batch_token`: gitleaks v8.21.2 default rule vault-batch-token in /static/app.js line 30 (the planted, generated value).
- `ks-kinds2` / `secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#yandex_api_key`: gitleaks v8.21.2 default rule yandex-api-key in /static/app.js line 31 (the planted, generated value).
- `ks-kinds2` / `test_secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#duffel_test_token`: gitleaks v8.21.2 default rule duffel-api-token in /static/app.js line 37 (the planted, generated value) (test mode: low).
- `ks-kinds2` / `test_secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#easypost_test_key`: gitleaks v8.21.2 default rule easypost-test-api-token in /static/app.js line 38 (the planted, generated value) (test mode: low).
- `ks-kinds2` / `test_secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#flutterwave_test_secret`: gitleaks v8.21.2 default rule flutterwave-secret-key in /static/app.js line 39 (the planted, generated value) (test mode: low).
- `ks-kinds2` / `test_secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#lob_test_key`: gitleaks v8.21.2 default rule lob-api-key in /static/app.js line 42 (the planted, generated value) (test mode: low).
- `ks-kinds2` / `test_secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#plaid_sandbox_token`: gitleaks v8.21.2 default rule plaid-api-token in /static/app.js line 40 (the planted, generated value) (test mode: low).
- `ks-kinds2` / `test_secret_in_javascript` at `https://ks-kinds2.lab.test/static/app.js#shippo_test_token`: gitleaks v8.21.2 default rule shippo-api-token in /static/app.js line 41 (the planted, generated value) (test mode: low).
- `ks-privkey` / `secret_in_javascript` at `https://ks-privkey.lab.test/static/config.js#private_key`: gitleaks v8.21.2 default rules (local lab run 2026-11-23): private-key in /static/config.js (the planted RSA private key in a template literal).
- `ks-smap-gh` / `secret_in_javascript` at `https://ks-smap-gh.lab.test/static/app.min.js.map#github_pat`: gitleaks v8.21.2 default rules on the source the map reconstructs (lab run 2026-12-03): github-pat in ../src/auth.ts, which minification stripped from the delivered bundle.
- `ks-smap-live` / `secret_in_javascript` at `https://ks-smap-live.lab.test/static/app.min.js.map#stripe_live_secret`: gitleaks v8.21.2 default rules on the source the map reconstructs (lab run 2026-12-03): stripe-access-token, sk_live_ prefix, in ../src/config.ts.
- `ks-smap-test` / `test_secret_in_javascript` at `https://ks-smap-test.lab.test/static/app.min.js.map#stripe_test_secret`: gitleaks v8.21.2 default rules on the source the map reconstructs (lab run 2026-12-03): stripe-access-token, sk_test_ prefix, in ../src/pay.ts.
- `ks-testkey` / `test_secret_in_javascript` at `https://ks-testkey.lab.test/static/pay.js#stripe_test_secret`: gitleaks v8.21.2 default rules (local lab run 2026-11-23): stripe-access-token, sk_test_ prefix, in /static/pay.js line 1.

