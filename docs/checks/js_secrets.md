# Check `js_secrets` — credentials shipped to every visitor's browser

- **Code:** `apps/scanner/internal/checks/js_secrets.go` · tests: `js_secrets_test.go`
- **Rules:** `secret_rules.go`, shared with [`repo_secrets`](repo_secrets.md)
- **i18n:** `checks.json` → `js_secrets` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0015); free plan since migration 0048 (exposed secrets are never a paid extra)
- **Accuracy:** [`docs/accuracy/js_secrets.md`](../accuracy/js_secrets.md) · **Decision record:** [ADR-0007](../adr/0007-phase4a-depth-methodology.md) ("content signals: keys in JS bundles")

## What it detects

| Finding key | Severity | Params | When |
|---|---|---|---|
| `secret_in_javascript` | high | `secret_type`, `script`, `count` | a live credential (one of `repo_secrets`' `hardcoded_secret` rules) in the home page's HTML, one of its same-origin scripts, or the original source a script's source map embeds |
| `test_secret_in_javascript` | low | `secret_type`, `script`, `count` | a test-mode credential (for example a Stripe `sk_test_` key) in the same places |

One finding per (page or script, rule). The location is `<url>#<rule>`. For a credential found in
reconstructed source, `<url>` is the **source map's** URL, so one finding is reported per (map,
rule) regardless of which source file holds it.

**Severity (ADR-0007 rubric):**

- **high (`secret_in_javascript`):** an outsider can use the credential directly. GuardHub does
  not try it, because that would be an active test, so it does not claim "critical" (a proven
  working secret).
- **low (`test_secret_in_javascript`):** test-mode keys reach only the provider's test
  environment.

## Rules

`repo_secrets`' provider rules apply: a fixed prefix or structure only that provider's credentials
have, with its placeholder and entropy filters. The rules cover:

- **Code hosts and package registries:** GitHub and GitLab tokens, npm, PyPI and RubyGems tokens.
- **Messaging:** Slack tokens and webhooks, Telegram bot tokens, SendGrid keys.
- **Payments and commerce:** Stripe secret and restricted keys, Shopify access tokens.
- **Cryptographic material:** private keys.
- **AI providers:** OpenAI and Anthropic keys, Hugging Face user and organization tokens, Cohere
  keys (no prefix: only next to the name `cohere` / `CO_API_KEY`).
- **Infrastructure:** AWS secret keys, Azure storage account keys, DigitalOcean tokens and
  database URLs with a password; Databricks, PlanetScale, Grafana Cloud / service account,
  Dynatrace, Terraform Cloud and HashiCorp Vault (`hvs.`) tokens.
- **Developer platforms and secret stores:** 1Password service account tokens, age secret keys,
  Doppler, Postman, Pulumi, Linear and Prefect keys, Square access tokens (`sq0atp-` only).

- **Second set (2026-12, `secret_rules_more.go`, 39 rules covering 52 gitleaks rules):** the other
  GitLab token kinds, Microsoft Entra ID client secrets, Cloudflare Origin CA keys, Fly.io,
  OpenShift, Scalingo and Vault batch tokens, Slack configuration tokens, Teams webhooks, Brevo,
  Mailgun, Duffel, EasyPost, Shippo, Lob, Plaid, GoCardless and Flutterwave keys, Twilio and
  New Relic keys, and developer-tool tokens (Adobe, Authress, Clojars, Frame.io, Grafana API keys,
  Harness, Infracost, 42 Intra, Octopus Deploy, ReadMe, Sidekiq, Typeform, Defined Networking).
  Their test-mode variants (Duffel, EasyPost, Shippo, Lob, Flutterwave, Plaid sandbox) are
  `test_secret_in_javascript`. The full list and what stays out are in
  [`repo_secrets`](repo_secrets.md).

Every rule added in 2026-12 mirrors a gitleaks v8.21.2 default rule, the oracle's, so each is
measured (lab targets `ks-kinds` and `ks-kinds2`: one planted value per kind; `ks-kindsfake` and
`ks-kinds2fake`: look-alikes that must not be reported). Where a rule is stricter than gitleaks'
(Octopus Deploy and Twilio keys need digits; Lob needs `lob` as a whole word, not inside `blob`),
the difference is pinned by unit tests, not lab targets. Kinds gitleaks v8.21.2 has no rule for (Groq, Replicate, xAI, Perplexity,
OpenRouter keys) are not added: without an independent oracle they cannot be measured.

**Not reported:**

- **Keys meant for browsers:** Google browser API keys, Stripe publishable keys (`pk_`),
  Firebase web configuration, Flutterwave public keys, New Relic browser keys and Mapbox public
  tokens. No rule exists for them.
- **The generic "password = …" rule:** minified code is full of such names with labels as values.
- **Placeholders:** `ghp_xxxx…`, `your-key-here` and the like.

## Scope

- **Read:** the home page's HTML (after same-host redirects), which includes inline scripts and
  attributes.
- **Scripts:** the first 10 `<script src>` tags. At most 6 same-origin scripts are fetched, each
  read up to the probe's 256 KiB. An HTML answer is an error page, not the script.
- **Cross-origin scripts are never fetched.**
- **Source maps:** for every fetched same-origin script, its source map is followed exactly as
  [`exposed_files`](exposed_files.md)' `source_map_exposed` does — a `SourceMap`/`X-SourceMap`
  response header, else the last `//# sourceMappingURL=` comment; only a same-origin, non-`data:`
  map is fetched — and the original source it embeds (`sourcesContent`) is scanned too. A
  credential minification stripped from the delivered bundle is still shipped, in full, inside the
  map. A map larger than the probe's 256 KiB is truncated and so never parses: the finding is
  missed, never guessed.
- **Evidence holds masked values only.**

## Validation

**Lab targets** (`ks-*`, `nginx/ks.conf`): `clean`'s headers and TLS. The pages and scripts in
`test_corpus/ks/` carry secret **templates**, which `labrepo materialize` (`ks-init`) fills at lab
start, so no credential-shaped string is committed.

- **Positives:**
  - a GitHub token in a script (`ks-github`);
  - a Stripe live key in an inline script (`ks-inline`);
  - a private key in a template literal (`ks-privkey`);
  - a Stripe test key (`ks-testkey`);
  - a GitHub token in the source a bundle's source map reconstructs (`ks-smap-gh`);
  - a Stripe live key reconstructed from a source map (`ks-smap-live`);
  - a Stripe test key reconstructed from a source map (`ks-smap-test`, `test_secret_in_javascript`).
- **Negatives:**
  - `ks-public`: a publishable `pk_live_` key, an all-x placeholder and form labels;
  - `ks-smap-clean`: a source map whose reconstructed source holds no credential (`source_map_exposed`
    still fires; `js_secrets` does not).

**Independent truth:** `test_corpus/oracles/secrets/oracle_secrets.py`, run by
`oracles/headers/run.sh` in CI's `header-truth` job.

- **Fetching:** curl and Python's HTML parser fetch the page and every same-origin script, then
  follow each script to its source map (the same discovery rule) and write out the original source
  it embeds. The raw map is fetched outside the scan directory, so gitleaks never scans the map
  file itself — only the delivered scripts and the reconstructed source.
- **Scanning:** gitleaks v8.21.2 scans them unmodified with its default rules. This is the same
  release CI's secret scan uses. A credential in reconstructed source keys to the map's URL.
- **Mapping:** its findings count only for the credential kinds declared above (rule mapping in
  the oracle). Its publishable-key and generic rules are listed in the notes only.

`compare.py` fails the job on any manifest mismatch.
