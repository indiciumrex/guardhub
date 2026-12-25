package labfixture

// Generators for the credential kinds of checks/secret_rules_more.go (2026-12).
// As in secrets.go, every prefix is split so the repository never holds a
// credential-shaped literal; none of the values is a real credential.

const (
	alnumLower = "abcdefghijklmnopqrstuvwxyz0123456789"
	alnumDash  = alnum + "_-"
	hexAtoH    = "0123456789abcdefgh" // Flutterwave's [a-h0-9]
)

func uuidHex(seed string) string {
	h := Chars(seed, hexLower, 32)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

var moreGenerators = map[string]func(seed string) string{
	"adobe_client_secret": func(s string) string { return "p8" + "e-" + Chars(s, alnum, 32) },
	"authress_key": func(s string) string {
		return "sc" + "_" + Chars(s+"a", alnum, 12) + "." + Chars(s+"b", alnum, 5) + ".ac" + "c_" + Chars(s+"c", alnumLower, 20) + "." + Chars(s+"d", alnum, 60)
	},
	"azure_ad_client_secret": func(s string) string {
		return Chars(s+"a", alnum, 3) + Chars(s+"n", "123456789", 1) + "Q" + "~" + Chars(s+"b", alnum, 32)
	},
	"clojars_token": func(s string) string { return "CLOJARS" + "_" + Chars(s, alnumLower, 60) },
	"cloudflare_origin_ca_key": func(s string) string {
		return "v1" + ".0-" + Chars(s+"a", hexLower, 24) + "-" + Chars(s+"b", hexLower, 146)
	},
	"duffel_live_token":       func(s string) string { return "duffel_" + "live_" + Chars(s, alnum, 43) },
	"duffel_test_token":       func(s string) string { return "duffel_" + "test_" + Chars(s, alnum, 43) },
	"easypost_key":            func(s string) string { return "EZ" + "AK" + Chars(s, alnum, 54) },
	"easypost_test_key":       func(s string) string { return "EZ" + "TK" + Chars(s, alnum, 54) },
	"flutterwave_test_secret": func(s string) string { return "FLWSECK_" + "TEST-" + Chars(s, hexAtoH, 32) + "-X" },
	"flyio_token":             func(s string) string { return "fo" + "1_" + Chars(s, alnumDash, 43) },
	"frameio_token":           func(s string) string { return "fio" + "-u-" + Chars(s, alnum, 64) },
	"gitlab_token":            func(s string) string { return "gl" + "ptt-" + Chars(s, hexLower, 40) },
	"grafana_api_key":         func(s string) string { return "eyJrIj" + "oi" + Chars(s, alnum, 80) },
	"harness_key": func(s string) string {
		return "pa" + "t." + Chars(s+"a", alnum, 22) + "." + Chars(s+"b", alnum, 24) + "." + Chars(s+"c", alnum, 20)
	},
	"infracost_token": func(s string) string { return "ic" + "o-" + Chars(s, alnum, 32) },
	"intra42_secret":  func(s string) string { return "s-s4t2" + "ud-" + Chars(s, hexLower, 64) },
	"mailgun_key":     func(s string) string { return "ke" + "y-" + Chars(s, hexLower, 32) }, // planted next to "mailgun"
	"teams_webhook": func(s string) string {
		return "https://" + Chars(s+"h", alnumLower, 8) + ".webhook.office" + ".com/webhookb2/" + uuidHex(s+"a") + "@" + uuidHex(s+"b") +
			"/IncomingWebhook/" + Chars(s+"c", alnumLower, 32) + "/" + uuidHex(s+"d")
	},
	"newrelic_key":        func(s string) string { return "NR" + "AK-" + Chars(s, upperNum, 27) },
	"octopus_deploy_key":  func(s string) string { return "AP" + "I-" + Chars(s, upperNum, 26) },
	"openshift_token":     func(s string) string { return "sha256" + "~" + Chars(s, alnumDash, 43) },
	"plaid_access_token":  func(s string) string { return "access-" + "production-" + uuidHex(s) },
	"plaid_sandbox_token": func(s string) string { return "access-" + "sandbox-" + uuidHex(s) },
	"readme_key":          func(s string) string { return "rd" + "me_" + Chars(s, alnumLower, 70) },
	"scalingo_token":      func(s string) string { return "tk-" + "us-" + Chars(s, alnumDash, 48) },
	"brevo_key": func(s string) string {
		return "xkey" + "sib-" + Chars(s+"a", hexLower, 64) + "-" + Chars(s+"b", alnum, 16)
	},
	"shippo_live_token": func(s string) string { return "shippo_" + "live_" + Chars(s, hexLower, 40) },
	"shippo_test_token": func(s string) string { return "shippo_" + "test_" + Chars(s, hexLower, 40) },
	"sidekiq_credentials": func(s string) string {
		return "https://" + Chars(s+"u", hexLower, 8) + ":" + Chars(s+"p", hexLower, 8) + "@gems.contribsys" + ".com/"
	},
	"slack_config_token": func(s string) string { return "xo" + "xe.xoxp-1-" + Chars(s, upperNum, 164) },
	"twilio_key":         func(s string) string { return "S" + "K" + Chars(s, hexLower, 32) },
	"typeform_token":     func(s string) string { return "tf" + "p_" + Chars(s, alnum, 59) },
	"vault_batch_token":  func(s string) string { return "hv" + "b." + Chars(s, alnum, 150) },
	"yandex_api_key":     func(s string) string { return "AQ" + "VN" + Chars(s, alnum, 36) }, // planted next to "yandex"
	"defined_networking_token": func(s string) string {
		return "dn" + "key-" + Chars(s+"a", alnum, 26) + "-" + Chars(s+"b", alnum, 52)
	},
	"digitalocean_refresh": func(s string) string { return "dor_" + "v1_" + Chars(s, hexLower, 64) },
	"gocardless_token":     func(s string) string { return "li" + "ve_" + Chars(s, alnum, 40) },    // planted next to "gocardless"
	"lob_live_key":         func(s string) string { return "li" + "ve_" + Chars(s, hexLower, 35) }, // planted next to "lob"
	"lob_test_key":         func(s string) string { return "te" + "st_" + Chars(s, hexLower, 35) }, // planted next to "lob"
}

func init() {
	for k, g := range moreGenerators {
		generators[k] = g
	}
}
