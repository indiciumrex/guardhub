package checks

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/hksolutions/guardhub/apps/scanner/internal/labfixture"
)

var labTemplate = regexp.MustCompile(`\{\{secret:([a-z0-9_]+):([A-Za-z0-9_-]+)\}\}`) // as cmd/labrepo

// labPage reads a test_corpus/ks page with its {{secret:…}} templates filled,
// as the lab's ks-init does at start.
func labPage(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile("../../../../test_corpus/ks/" + rel)
	if err != nil {
		t.Fatal(err)
	}
	return labTemplate.ReplaceAllStringFunc(string(b), func(m string) string {
		sub := labTemplate.FindStringSubmatch(m)
		return labfixture.MustSecret(sub[1], sub[2])
	})
}

func TestSecondKindsLabPage(t *testing.T) {
	// ks-kinds2: one finding per planted credential, each by its own rule.
	got := secretFindings(t, map[string]string{"static/app.js": labPage(t, "kinds2/static/app.js")})
	var rules []string
	for loc, f := range got {
		rules = append(rules, strings.TrimPrefix(loc, "static/app.js#")+"="+f.FindingKey)
	}
	sort.Strings(rules)
	want := []string{
		"adobe_client_secret=hardcoded_secret", "authress_key=hardcoded_secret", "azure_ad_client_secret=hardcoded_secret",
		"brevo_key=hardcoded_secret", "clojars_token=hardcoded_secret", "cloudflare_origin_ca_key=hardcoded_secret",
		"defined_networking_token=hardcoded_secret", "digitalocean_token=hardcoded_secret", "duffel_live_token=hardcoded_secret",
		"duffel_test_token=test_mode_secret", "easypost_key=hardcoded_secret", "easypost_test_key=test_mode_secret",
		"flutterwave_test_secret=test_mode_secret", "flyio_token=hardcoded_secret", "frameio_token=hardcoded_secret",
		"gitlab_token=hardcoded_secret", "gocardless_token=hardcoded_secret", "grafana_api_key=hardcoded_secret",
		"harness_key=hardcoded_secret", "infracost_token=hardcoded_secret", "intra42_secret=hardcoded_secret",
		"lob_live_key=hardcoded_secret", "lob_test_key=test_mode_secret", "mailgun_key=hardcoded_secret",
		"newrelic_key=hardcoded_secret", "octopus_deploy_key=hardcoded_secret", "openshift_token=hardcoded_secret",
		"plaid_access_token=hardcoded_secret", "plaid_sandbox_token=test_mode_secret", "readme_key=hardcoded_secret",
		"scalingo_token=hardcoded_secret", "shippo_live_token=hardcoded_secret", "shippo_test_token=test_mode_secret",
		"sidekiq_credentials=hardcoded_secret", "slack_config_token=hardcoded_secret", "teams_webhook=hardcoded_secret",
		"twilio_key=hardcoded_secret", "typeform_token=hardcoded_secret", "vault_batch_token=hardcoded_secret",
		"yandex_api_key=hardcoded_secret",
	}
	if strings.Join(rules, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(rules, "\n"), strings.Join(want, "\n"))
	}
}

func TestSecondKindsLookAlikesAreNotReported(t *testing.T) {
	// ks-kinds2fake, filled as in the lab: nothing may be reported.
	if got := secretFindings(t, map[string]string{"static/app.js": labPage(t, "kinds2fake/static/app.js")}); len(got) != 0 {
		t.Fatalf("look-alikes reported: %v", got)
	}
}

func TestSecondKindsStricterThanGitleaks(t *testing.T) {
	// Shapes gitleaks' rule also accepts but that are not credentials; kept out
	// of the lab (the oracle would list them) and pinned here instead.
	hex35 := labfixture.Chars("blob", "0123456789abcdef", 35)
	cases := map[string]string{
		"octopus: all-letter constant":   `const name = "API-` + "DOCUMENTATION" + `REFERENCEXYZW";`,
		"lob: inside the word blob":      `blob_key = 'live_` + hex35 + `'`,
		"mailgun: key- with no provider": `const k = "key-` + labfixture.Chars("mg", "0123456789abcdef", 32) + `";`,
		"twilio: SK glued to a word":     `const x = "DISK` + labfixture.Chars("tw", "0123456789abcdef", 32) + `";`,
		"twilio: no digits":              `const x = "SKabcdefabcdefabcdefabcdefabcdefab";`,
		"openshift: SRI hash":            `<script integrity="sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=">`,
		// keys meant for browsers have no rule (prefixes split: our own secret scan stays clean)
		"flutterwave: public key":  `const k = "FLWPUBK_` + "TEST-" + labfixture.Chars("fp", "0123456789abcdefgh", 32) + `-X";`,
		"new relic: browser key":   `const newrelic_browser = "NRJS` + "-" + labfixture.Chars("nr", "0123456789abcdef", 19) + `";`,
		"gitlab: prefix in a word": `const s = "xglptt-` + labfixture.Chars("gl", "0123456789abcdef", 40) + `";`,
	}
	for name, line := range cases {
		if got := secretFindings(t, map[string]string{"src/a.js": line + "\n"}); len(got) != 0 {
			t.Errorf("%s: reported %v", name, got)
		}
	}
}
