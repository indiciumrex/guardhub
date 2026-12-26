package checks

// header_quality, second set (Tier 2 deepening): nonce hygiene, strict-dynamic
// misuse and the isolation headers' values. Still passive and headers only:
// the one extra request is a second plain GET of the home page, made only when
// its policy uses a script nonce, to see whether the nonce changes.
//
//   - csp_nonce_reused: the effective script directive's nonce is the same in
//     two consecutive answers. A nonce is only a secret if it is new for every
//     response; a fixed one is known to any attacker, who can put it on an
//     injected <script> (it then works like 'unsafe-inline').
//   - csp_nonce_short: a nonce shorter than 8 characters (Google CSP
//     Evaluator's NONCE_LENGTH, the lab's ground truth).
//   - csp_strict_dynamic_without_nonce: 'strict-dynamic' in the effective
//     script directive with no nonce or hash next to it. CSP3 browsers then
//     ignore the host allowlist and 'unsafe-inline' and block every script
//     the page names (CSP Evaluator's STRICT_DYNAMIC_NOT_STANDALONE).
//   - coop_invalid / corp_invalid: Cross-Origin-Opener-Policy or
//     Cross-Origin-Resource-Policy is sent with a value browsers do not know,
//     so they apply the unsafe default (no isolation, any site may embed).
//
// Deliberately absent: "CORP/COEP missing". Cross-origin isolation is only
// needed by pages that use SharedArrayBuffer-class features; reporting its
// absence on every site would be noise. Hashes are static by design, so
// "hash reuse" is not a weakness.

import (
	"strings"
)

// scriptNonces returns the nonce values in the effective script directive
// (script-src, else default-src) of every policy.
func scriptNonces(policies []cspPolicy) map[string]bool {
	out := map[string]bool{}
	for _, p := range policies {
		srcs, _ := scriptSources(p)
		for _, s := range srcs {
			if v, ok := nonceValue(s); ok {
				out[v] = true
			}
		}
	}
	return out
}

// nonceValue returns X for a 'nonce-X' source.
func nonceValue(src string) (string, bool) {
	if !strings.HasPrefix(src, "'nonce-") || !strings.HasSuffix(src, "'") || len(src) <= len("'nonce-'") {
		return "", false
	}
	return src[len("'nonce-") : len(src)-1], true
}

// sharesNonce reports whether any nonce of a is also in b.
func sharesNonce(a, b map[string]bool) bool {
	for n := range a {
		if b[n] {
			return true
		}
	}
	return false
}

// shortNonce: some directive of some policy carries a nonce under 8
// characters (CSP Evaluator checks every directive, so this does too).
func shortNonce(policies []cspPolicy) bool {
	for _, p := range policies {
		for _, srcs := range p {
			for _, s := range srcs {
				if v, ok := nonceValue(s); ok && len(v) < 8 {
					return true
				}
			}
		}
	}
	return false
}

// strictDynamicAlone: some policy's effective script directive has
// 'strict-dynamic' and no nonce or hash at all. Any 'nonce-'/'sha…-' source
// counts, even one with an unusual charset, so this never reports a policy
// that a browser might still run nonced scripts under.
func strictDynamicAlone(policies []cspPolicy) bool {
	for _, p := range policies {
		srcs, _ := scriptSources(p)
		if !contains(srcs, "'strict-dynamic'") {
			continue
		}
		trusted := false
		for _, s := range srcs {
			if strings.HasPrefix(s, "'nonce-") || strings.HasPrefix(s, "'sha256-") ||
				strings.HasPrefix(s, "'sha384-") || strings.HasPrefix(s, "'sha512-") {
				trusted = true
				break
			}
		}
		if !trusted {
			return true
		}
	}
	return false
}

// coopValues are the Cross-Origin-Opener-Policy values of the HTML standard
// (§7.1.3.1), noopener-allow-popups included.
var coopValues = map[string]bool{
	"unsafe-none": true, "same-origin-allow-popups": true, "same-origin": true, "noopener-allow-popups": true,
}

// invalidCOOP: the header is present and its value (before any ;report-to
// parameter) is not one browsers know. v is every COOP header joined with
// ", ", as browsers read it, so a repeated header ("same-origin, same-origin")
// is reported: it no longer parses as one value and isolates nothing.
// Case-insensitive on purpose: a value that differs only in case is not
// reported.
func invalidCOOP(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false // coop_missing
	}
	if i := strings.IndexByte(v, ';'); i >= 0 {
		v = v[:i]
	}
	return !coopValues[strings.ToLower(strings.TrimSpace(v))]
}

// invalidCORP: the header is present and is not same-site, same-origin or
// cross-origin (Fetch §3.6). Read like Mozilla's Observatory: the first
// header, trimmed and lower-cased.
func invalidCORP(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return false
	}
	return v != "same-site" && v != "same-origin" && v != "cross-origin"
}
