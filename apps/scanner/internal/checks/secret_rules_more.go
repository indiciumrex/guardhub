package checks

// More provider credential rules (2026-12, quality mandate Tier 2). Each one
// mirrors a gitleaks v8.21.2 default rule, the lab oracle's
// (test_corpus/oracles/secrets), and keeps the shared rule set's contract:
// a provider-specific prefix or structure, so a match is a credential and not
// a guess. Where gitleaks needs the provider's name next to the value (Mailgun,
// Yandex, GoCardless, Lob) so does the rule here.
//
// Deliberately absent, like the publishable keys in secret_rules.go:
//   - identifiers that are not secrets on their own: AWS (AKIA…) and Alibaba
//     (LTAI…) access key IDs, Yandex static key IDs;
//   - short-lived tokens: GitHub app/installation tokens (ghu_, ghs_), GitLab
//     session cookies, Yandex IAM tokens (t1.…);
//   - browser-side keys: Mapbox pk., Lob and Mailgun public keys, New Relic
//     browser keys, GitLab feature-flag client tokens, Flutterwave public keys;
//   - rules whose shape also fits ordinary data in a bundle: Facebook tokens
//     (EAAC…/EAAM… is also a base64 run in an inlined font or image), JWTs
//     (baas_config judges those), keyword-only rules (a 32-character value next
//     to a provider's name), curl command lines, Kubernetes Secret manifests.

import "regexp"

func rx(s string) *regexp.Regexp { return regexp.MustCompile(s) }

var moreSecretRules = []secretRule{
	{
		id: "adobe_client_secret", secretType: "Adobe client secret", key: "hardcoded_secret",
		re: rx(`\b(p8e-[A-Za-z0-9]{32})(?:[^A-Za-z0-9]|$)`), group: 1,
		keywords: []string{"p8e-"}, minEntropy: 3.5,
	},
	{
		id: "authress_key", secretType: "Authress service client access key", key: "hardcoded_secret",
		re:       rx(`\b((?:sc|ext|scauth|authress)_[A-Za-z0-9]{5,30}\.[A-Za-z0-9]{4,6}\.acc[_-][A-Za-z0-9-]{10,32}\.[A-Za-z0-9+/_=-]{30,120})(?:[^A-Za-z0-9+/_=-]|$)`),
		group:    1,
		keywords: []string{".acc_", ".acc-"}, minEntropy: 3.5,
	},
	{
		// Microsoft Entra ID (Azure AD) client secret: three characters, a digit,
		// "Q~", then 31 to 34 more.
		id: "azure_ad_client_secret", secretType: "Microsoft Entra ID (Azure AD) client secret", key: "hardcoded_secret",
		re:       rx(`(?:^|[\\'"\x60\s>=:(,)])([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})(?:$|[\\'"\x60\s<),])`),
		group:    1,
		keywords: []string{"Q~"}, minEntropy: 3.5,
	},
	{
		id: "clojars_token", secretType: "Clojars deploy token", key: "hardcoded_secret",
		re: rx(`(?i)\b(clojars_[a-z0-9]{60})(?:[^a-z0-9]|$)`), group: 1,
		keywords: []string{"CLOJARS_", "clojars_"}, minEntropy: 3.5,
	},
	{
		id: "cloudflare_origin_ca_key", secretType: "Cloudflare Origin CA key", key: "hardcoded_secret",
		re: rx(`\b(v1\.0-[a-f0-9]{24}-[a-f0-9]{146})(?:[^A-Za-z0-9]|$)`), group: 1,
		keywords: []string{"v1.0-"}, minEntropy: 3.5,
	},
	{
		id: "duffel_live_token", secretType: "Duffel live API token", key: "hardcoded_secret",
		re: rx(`\b(duffel_live_[A-Za-z0-9_=\-]{43})(?:[^A-Za-z0-9_=\-]|$)`), group: 1,
		keywords: []string{"duffel_live_"}, minEntropy: 3.5,
	},
	{
		id: "duffel_test_token", secretType: "Duffel test-mode API token", key: "test_mode_secret",
		re: rx(`\b(duffel_test_[A-Za-z0-9_=\-]{43})(?:[^A-Za-z0-9_=\-]|$)`), group: 1,
		keywords: []string{"duffel_test_"}, minEntropy: 3.5,
	},
	{
		id: "easypost_key", secretType: "EasyPost production API key", key: "hardcoded_secret",
		re: rx(`\b(EZAK[A-Za-z0-9]{54})\b`), group: 1,
		keywords: []string{"EZAK"}, minEntropy: 3.5,
	},
	{
		id: "easypost_test_key", secretType: "EasyPost test-mode API key", key: "test_mode_secret",
		re: rx(`\b(EZTK[A-Za-z0-9]{54})\b`), group: 1,
		keywords: []string{"EZTK"}, minEntropy: 3.5,
	},
	{
		// The test-mode secret key, or its 12-character encryption key.
		id: "flutterwave_test_secret", secretType: "Flutterwave test-mode secret or encryption key", key: "test_mode_secret",
		re: rx(`\b(FLWSECK_TEST-[a-hA-H0-9]{12}(?:[a-hA-H0-9]{20}-X)?)(?:[^A-Za-z0-9_\-]|$)`), group: 1,
		keywords: []string{"FLWSECK_TEST-"}, minEntropy: 2.5,
	},
	{
		id: "flyio_token", secretType: "Fly.io access token", key: "hardcoded_secret",
		re:       rx(`\b(fo1_[\w-]{43}|fm1[ar]_[A-Za-z0-9+/]{100,}={0,3}|fm2_[A-Za-z0-9+/]{100,}={0,3})(?:[^\w+/=-]|$)`),
		group:    1,
		keywords: []string{"fo1_", "fm1a_", "fm1r_", "fm2_"}, minEntropy: 4.0,
	},
	{
		id: "frameio_token", secretType: "Frame.io API token", key: "hardcoded_secret",
		re: rx(`\b(fio-u-[A-Za-z0-9_=\-]{64})(?:[^A-Za-z0-9_=\-]|$)`), group: 1,
		keywords: []string{"fio-u-"}, minEntropy: 3.5,
	},
	{
		// The GitLab token kinds besides personal access tokens (gitlab_pat):
		// pipeline trigger, runner, deploy, feed, SCIM, incoming mail, agent,
		// OAuth application secret, CI/CD job and runner registration tokens.
		id: "gitlab_token", secretType: "GitLab token (pipeline, runner, deploy, OAuth or other)", key: "hardcoded_secret",
		re:       rx(`\b(glptt-[0-9a-f]{40}|(?:glrt|gldt|glft|glsoat)-[0-9A-Za-z_\-]{20,}|glimt-[0-9A-Za-z_\-]{25,}|glagent-[0-9A-Za-z_\-]{50,}|gloas-[0-9A-Za-z_\-]{64,}|glcbt-[0-9A-Za-z]{1,5}_[0-9A-Za-z_\-]{20,}|GR1348941[\w-]{20,})`),
		group:    1,
		keywords: []string{"glptt-", "glrt-", "gldt-", "glft-", "glsoat-", "glimt-", "glagent-", "gloas-", "glcbt-", "GR1348941"}, minEntropy: 3.0,
	},
	{
		// Grafana's legacy API keys: base64 of {"k":"…
		id: "grafana_api_key", secretType: "Grafana API key", key: "hardcoded_secret",
		re: rx(`\b(eyJrIjoi[A-Za-z0-9]{70,400}={0,3})(?:[^A-Za-z0-9=]|$)`), group: 1,
		keywords: []string{"eyJrIjoi"}, minEntropy: 4.0,
	},
	{
		id: "harness_key", secretType: "Harness personal or service account token", key: "hardcoded_secret",
		re: rx(`\b((?:pat|sat)\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{20})\b`), group: 1,
		keywords: []string{"pat.", "sat."}, minEntropy: 3.5,
	},
	{
		id: "infracost_token", secretType: "Infracost API token", key: "hardcoded_secret",
		re: rx(`\b(ico-[A-Za-z0-9]{32})\b`), group: 1,
		keywords: []string{"ico-"}, minEntropy: 3.5,
	},
	{
		id: "intra42_secret", secretType: "42 Intra client secret", key: "hardcoded_secret",
		re: rx(`\b(s-s4t2(?:ud|af)-[a-fA-F0-9]{64})\b`), group: 1,
		keywords: []string{"s-s4t2ud-", "s-s4t2af-"}, minEntropy: 3.0,
	},
	{
		// key-<32 hex> alone is too common a shape: only next to "mailgun".
		id: "mailgun_key", secretType: "Mailgun private API key", key: "hardcoded_secret",
		re:       rx(`(?i)mailgun[\w.\-]{0,20}["']?\s*(?:=|:|:=|=>)\s*["'\x60]?(key-[a-f0-9]{32})(?:["'\x60\s,;]|$)`),
		group:    1,
		keywords: []string{"mailgun", "Mailgun", "MAILGUN"}, minEntropy: 3.0,
	},
	{
		id: "teams_webhook", secretType: "Microsoft Teams incoming webhook URL", key: "hardcoded_secret",
		re:       rx(`(https://[a-z0-9]+\.webhook\.office\.com/webhookb2/[a-z0-9]{8}-(?:[a-z0-9]{4}-){3}[a-z0-9]{12}@[a-z0-9]{8}-(?:[a-z0-9]{4}-){3}[a-z0-9]{12}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9]{8}-(?:[a-z0-9]{4}-){3}[a-z0-9]{12})`),
		group:    1,
		keywords: []string{"webhook.office.com"},
	},
	{
		// User API keys and ingest (insert) keys; browser keys (NRJS-) are public.
		id: "newrelic_key", secretType: "New Relic user API or ingest key", key: "hardcoded_secret",
		re: rx(`\b(NRAK-[A-Z0-9]{27}|NRII-[A-Za-z0-9\-]{32})(?:[^A-Za-z0-9\-]|$)`), group: 1,
		keywords: []string{"NRAK-", "NRII-"}, minEntropy: 3.5,
	},
	{
		// API- plus 26 upper-case letters and digits; an all-letter constant
		// ("API-DOCUMENTATIONREFERENCE") is a name, not a key.
		id: "octopus_deploy_key", secretType: "Octopus Deploy API key", key: "hardcoded_secret",
		re: rx(`\b(API-[A-Z0-9]{26})\b`), group: 1,
		keywords: []string{"API-"}, minEntropy: 3.5,
		accept: func(m []string) bool { d := countDigits(m[1]); return d >= 3 && d <= 23 },
	},
	{
		id: "openshift_token", secretType: "OpenShift user token", key: "hardcoded_secret",
		re: rx(`\b(sha256~[\w-]{43})(?:[^\w-]|$)`), group: 1,
		keywords: []string{"sha256~"}, minEntropy: 3.5,
	},
	{
		id: "plaid_access_token", secretType: "Plaid access token", key: "hardcoded_secret",
		re: rx(`\b(access-(?:development|production)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`), group: 1,
		keywords: []string{"access-development-", "access-production-"}, minEntropy: 3.0,
	},
	{
		id: "plaid_sandbox_token", secretType: "Plaid sandbox access token", key: "test_mode_secret",
		re: rx(`\b(access-sandbox-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`), group: 1,
		keywords: []string{"access-sandbox-"}, minEntropy: 3.0,
	},
	{
		id: "readme_key", secretType: "ReadMe API key", key: "hardcoded_secret",
		re: rx(`\b(rdme_[a-z0-9]{70})\b`), group: 1,
		keywords: []string{"rdme_"}, minEntropy: 3.5,
	},
	{
		id: "scalingo_token", secretType: "Scalingo API token", key: "hardcoded_secret",
		re: rx(`\b(tk-us-[\w-]{48})(?:[^\w-]|$)`), group: 1,
		keywords: []string{"tk-us-"}, minEntropy: 3.5,
	},
	{
		id: "brevo_key", secretType: "Brevo (Sendinblue) API key", key: "hardcoded_secret",
		re: rx(`\b(xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16})\b`), group: 1,
		keywords: []string{"xkeysib-"}, minEntropy: 3.5,
	},
	{
		id: "shippo_live_token", secretType: "Shippo live API token", key: "hardcoded_secret",
		re: rx(`\b(shippo_live_[a-fA-F0-9]{40})\b`), group: 1,
		keywords: []string{"shippo_live_"}, minEntropy: 3.0,
	},
	{
		id: "shippo_test_token", secretType: "Shippo test-mode API token", key: "test_mode_secret",
		re: rx(`\b(shippo_test_[a-fA-F0-9]{40})\b`), group: 1,
		keywords: []string{"shippo_test_"}, minEntropy: 3.0,
	},
	{
		// Sidekiq Pro/Enterprise gem-server credentials in a source URL.
		id: "sidekiq_credentials", secretType: "Sidekiq Pro/Enterprise license credentials", key: "hardcoded_secret",
		re: rx(`(?i)\bhttps?://([a-f0-9]{8}:[a-f0-9]{8})@(?:gems|enterprise)\.contribsys\.com(?:[/#?:]|$)`), group: 1,
		keywords: []string{"contribsys.com"}, minEntropy: 2.5,
	},
	{
		id: "slack_config_token", secretType: "Slack app configuration token", key: "hardcoded_secret",
		re: rx(`(?i)\b(xoxe\.xox[bp]-\d-[A-Z0-9]{163,166}|xoxe-\d-[A-Z0-9]{146})\b`), group: 1,
		keywords: []string{"xoxe"}, minEntropy: 4.0,
	},
	{
		// SK + 32 hex characters, letters and digits mixed (a hex digest
		// glued to "SK" in a constant would need a word boundary on both sides).
		id: "twilio_key", secretType: "Twilio API key", key: "hardcoded_secret",
		re: rx(`\b(SK[0-9a-fA-F]{32})\b`), group: 1,
		keywords: []string{"SK"}, minEntropy: 3.0,
		accept: func(m []string) bool { d := countDigits(m[1][2:]); return d >= 4 && d <= 28 },
	},
	{
		id: "typeform_token", secretType: "Typeform personal access token", key: "hardcoded_secret",
		re: rx(`\b(tfp_[A-Za-z0-9\-_.=]{59})(?:[^A-Za-z0-9\-_.=]|$)`), group: 1,
		keywords: []string{"tfp_"}, minEntropy: 3.5,
	},
	{
		id: "vault_batch_token", secretType: "HashiCorp Vault batch token", key: "hardcoded_secret",
		re: rx(`\b(hvb\.[\w-]{138,300})(?:[^\w-]|$)`), group: 1,
		keywords: []string{"hvb."}, minEntropy: 4.0,
	},
	{
		id: "yandex_api_key", secretType: "Yandex Cloud API key", key: "hardcoded_secret",
		re:       rx(`(?i)yandex[\w.\-]{0,20}["']?\s*(?:=|:|:=|=>)\s*["'\x60]?(AQVN[A-Za-z0-9_\-]{35,38})(?:["'\x60\s,;]|$)`),
		group:    1,
		keywords: []string{"yandex", "Yandex", "YANDEX"}, minEntropy: 3.5,
	},
	{
		id: "defined_networking_token", secretType: "Defined Networking API token", key: "hardcoded_secret",
		re: rx(`\b(dnkey-[A-Za-z0-9=_\-]{26}-[A-Za-z0-9=_\-]{52})(?:[^A-Za-z0-9=_\-]|$)`), group: 1,
		keywords: []string{"dnkey-"}, minEntropy: 3.5,
	},
	{
		id: "gocardless_token", secretType: "GoCardless live access token", key: "hardcoded_secret",
		re:       rx(`(?i)gocardless[\w.\-]{0,20}["']?\s*(?:=|:|:=|=>)\s*["'\x60]?(live_[A-Za-z0-9\-_=]{40})(?:["'\x60\s,;]|$)`),
		group:    1,
		keywords: []string{"gocardless", "GoCardless", "GOCARDLESS"}, minEntropy: 3.5,
	},
	{
		// "lob" as a whole word ("blob_key" is not Lob's).
		id: "lob_live_key", secretType: "Lob live API key", key: "hardcoded_secret",
		re:       rx(`(?i)\blob[\w.\-]{0,20}["']?\s*(?:=|:|:=|=>)\s*["'\x60]?(live_[a-f0-9]{35})(?:["'\x60\s,;]|$)`),
		group:    1,
		keywords: []string{"lob", "Lob", "LOB"}, minEntropy: 3.0,
	},
	{
		id: "lob_test_key", secretType: "Lob test-mode API key", key: "test_mode_secret",
		re:       rx(`(?i)\blob[\w.\-]{0,20}["']?\s*(?:=|:|:=|=>)\s*["'\x60]?(test_[a-f0-9]{35})(?:["'\x60\s,;]|$)`),
		group:    1,
		keywords: []string{"lob", "Lob", "LOB"}, minEntropy: 3.0,
	},
}

func init() { secretRules = append(secretRules, moreSecretRules...) }

func countDigits(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			n++
		}
	}
	return n
}
