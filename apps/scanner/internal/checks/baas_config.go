package checks

// baas_config: a Supabase key that belongs on a server only, shipped to every
// visitor's browser in the home page's HTML, its same-origin scripts or the
// original source their source maps embed: the fetch surface js_secrets uses
// (pageSources). The site's own files are all it reads: the key is never used,
// Supabase and Firebase are never contacted, permissions are never tested
// (founder's ruling 2026-12-20; docs/checks/baas_config.md).
//
//   - supabase_service_role_key_exposed: a key that skips Row Level Security, in
//     either published form (guides/getting-started/api-keys, guides/auth/jwt-fields):
//     the legacy service_role JWT (iss "supabase", role "service_role") or a
//     secret key (prefix sb_secret_).
//   - supabase_access_token_exposed: an account access token (sbp_ and 40
//     hexadecimal characters, the shape Supabase's CLI checks).
//
// What a browser is meant to hold is never reported: the anon key, publishable
// keys (sb_publishable_), signed-in users' tokens and Firebase web config. A JWT
// counts only when it decodes in full: a header naming an algorithm other than
// "none", a payload with exactly that role and issuer, a signature of at least
// 32 bytes, and no exp in the past. Evidence holds masked values only.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	htmlx "golang.org/x/net/html"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

// BaaSConfig implements the baas_config check.
type BaaSConfig struct {
	now func() time.Time // nil = time.Now (tests pin it)
}

// ID implements Check.
func (BaaSConfig) ID() string { return evidence.CheckBaasConfig }

// baas rule ids (evidence location fragment) and the key_format param.
const (
	baasRuleJWT    = "supabase_service_role_jwt"
	baasRuleSecret = "supabase_secret_key"
	baasRuleToken  = "supabase_access_token"
	baasRuleHasura = "hasura_admin_secret"
)

var baasFormats = map[string]string{
	baasRuleJWT:    "service_role JWT",
	baasRuleSecret: "sb_secret_",
	baasRuleToken:  "access token",
	baasRuleHasura: "admin secret",
}

var (
	// a JWT's three base64url segments; the header and payload of a JSON JWT
	// always start with "eyJ" ({"). Boundaries are checked by baasBounded.
	baasJWTRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}`)
	// Supabase's secret-key prefix; Supabase documents no length, so at least
	// 20 characters after it, with the placeholder and entropy filters.
	baasSecretRe = regexp.MustCompile(`sb_secret_[A-Za-z0-9_-]{20,128}`)
	// An account access token (github.com/supabase/cli, auth/access-token.ts).
	baasTokenRe = regexp.MustCompile(`sbp_(?:oauth_|v0_)?([a-f0-9]{40})`)
	// Hasura's admin secret given as a literal to its header: an object member
	// ("x-hasura-admin-secret": "...") or a call (set("x-hasura-admin-secret", "...")).
	// Hasura: the secret bypasses every permission and must never reach a
	// front-end client (docs: auth/authentication/admin-secret-access).
	baasHasuraRe = regexp.MustCompile("(?i)[\"'`]x-hasura-admin-secret[\"'`]\\s*[:,]\\s*([\"'`])([^\"'`\\s\\\\]{12,256})[\"'`]")
)

// baasHasuraPlaceholder: words of the values docs and tutorials print instead
// of a real secret (Hasura's own example is "myadminsecretkey").
var baasHasuraPlaceholder = []string{"your", "secret", "admin", "example", "change", "xxx", "placeholder", "replace",
	"password", "hasura", "insert", "todo", "dummy", "sample", "test", "<", ">", "{", "}", "$", "process.env", "import.meta"}

// baasSupabaseIssuers: the iss of Supabase's API-key JWTs (jwt-fields: hosted
// projects use "supabase"). The self-hosted setup's published demo keys
// ("supabase-demo") are left out on purpose: tutorials and docs pages quote
// them, and a quoted demo key is not this site's key.
var baasSupabaseIssuers = map[string]bool{"supabase": true}

// Run implements Check.
func (c BaaSConfig) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	f := newFetcher(t)
	sources, err := pageSources(ctx, f)
	if err != nil {
		return nil, err
	}
	if sources == nil {
		return nil, f.done()
	}
	now := time.Now
	if c.now != nil {
		now = c.now
	}
	var out []evidence.Finding
	for i, s := range sources {
		text := string(s.body)
		hits := map[string][]string{} // rule -> distinct values, first-seen order
		add := func(rule, v string) {
			for _, x := range hits[rule] {
				if x == v {
					return
				}
			}
			hits[rule] = append(hits[rule], v)
		}
		for _, loc := range baasJWTRe.FindAllStringIndex(text, -1) {
			v := text[loc[0]:loc[1]]
			if baasBounded(text, loc, ".=") && serviceRoleJWT(v, now()) {
				add(baasRuleJWT, v)
			}
		}
		for _, loc := range baasSecretRe.FindAllStringIndex(text, -1) {
			v := text[loc[0]:loc[1]]
			if baasBounded(text, loc, "") && supabaseSecretKey(v) {
				add(baasRuleSecret, v)
			}
		}
		for _, m := range baasHasuraRe.FindAllStringSubmatch(scriptText(s, i), -1) {
			if hasuraSecret(m[2]) {
				add(baasRuleHasura, m[2])
			}
		}
		for _, loc := range baasTokenRe.FindAllStringSubmatchIndex(text, -1) {
			// entropy: not a made-up sample such as the CLI's own sbp_0102...1920
			if baasBounded(text, loc[:2], "") && shannon(text[loc[2]:loc[3]]) >= 3 {
				add(baasRuleToken, text[loc[0]:loc[1]])
			}
		}
		rules := make([]string, 0, len(hits))
		for r := range hits {
			rules = append(rules, r)
		}
		sort.Strings(rules)
		for _, rule := range rules {
			vals := hits[rule]
			where := s.url
			if s.fromMap {
				where = "the original source embedded in source map " + s.url
			}
			key, what := "supabase_service_role_key_exposed", " key"
			params := map[string]string{"script": evidence.Truncate(s.url, 200), "count": fmt.Sprint(len(vals))}
			provider := "Supabase"
			switch rule {
			case baasRuleToken:
				key, what = "supabase_access_token_exposed", ""
			case baasRuleHasura:
				key, what, provider = "hasura_admin_secret_exposed", "", "Hasura"
			default:
				params["key_format"] = baasFormats[rule]
			}
			payload := fmt.Sprintf("%s %s%s in %s: value %s", provider, baasFormats[rule], what, where, evidence.MaskSecret(vals[0]))
			if rule == baasRuleJWT {
				if ref := jwtClaim(vals[0], "ref"); ref != "" {
					payload += " (project ref " + evidence.Truncate(ref, 40) + ")"
				}
			}
			if n := len(vals); n > 1 {
				payload += fmt.Sprintf(" and %d more", n-1)
			}
			out = append(out, evidence.New(c.ID(), key, params, evidence.KindHttpResponse, s.url+"#"+rule, payload))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Evidence.Location < out[j].Evidence.Location })
	return out, f.done()
}

// baasBounded: the match is a whole token, not part of a longer identifier or
// base64url run (extra: further characters that may not follow it).
func baasBounded(text string, loc []int, extra string) bool {
	word := func(b byte) bool {
		return b == '_' || b == '-' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
	}
	if loc[0] > 0 && (word(text[loc[0]-1]) || text[loc[0]-1] == '.') {
		return false
	}
	if loc[1] < len(text) && (word(text[loc[1]]) || strings.IndexByte(extra, text[loc[1]]) >= 0) {
		return false
	}
	return true
}

// b64urlJSON decodes one JWT segment (base64url, padding optional) into a JSON
// object.
func b64urlJSON(seg string) (map[string]any, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(seg, "="))
	if err != nil {
		return nil, false
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

// serviceRoleJWT reports a Supabase service_role API key that has not expired
// at now.
func serviceRoleJWT(tok string, now time.Time) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	h, ok := b64urlJSON(parts[0])
	if !ok {
		return false
	}
	alg, _ := h["alg"].(string)
	if alg == "" || strings.EqualFold(alg, "none") {
		return false
	}
	p, ok := b64urlJSON(parts[1])
	if !ok {
		return false
	}
	role, _ := p["role"].(string)
	iss, _ := p["iss"].(string)
	if role != "service_role" || !baasSupabaseIssuers[iss] {
		return false
	}
	if e, present := p["exp"]; present {
		exp, isNum := e.(float64)
		if !isNum || int64(exp) <= now.Unix() {
			return false
		}
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[2], "="))
	return err == nil && len(sig) >= 32
}

// jwtClaim returns a string claim of tok's payload ("" when absent).
func jwtClaim(tok, claim string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	p, ok := b64urlJSON(parts[1])
	if !ok {
		return ""
	}
	v, _ := p[claim].(string)
	return v
}

// supabaseSecretKey: an sb_secret_ value that is not a placeholder and whose
// random part is not visibly made up.
func supabaseSecretKey(v string) bool {
	rest := strings.TrimPrefix(v, "sb_secret_")
	return !placeholderValue(rest, false) && shannon(rest) >= 3.5
}

// scriptText is what a browser runs from source i: a script or an embedded
// original source as is, and only the inline <script> elements of the home
// page (index 0), never its text, where code samples are shown.
func scriptText(s pageSource, i int) string {
	if i != 0 || s.fromMap {
		return string(s.body)
	}
	var b strings.Builder
	z := htmlx.NewTokenizer(bytes.NewReader(s.body))
	in := false
	for {
		switch z.Next() {
		case htmlx.ErrorToken:
			return b.String()
		case htmlx.StartTagToken:
			name, _ := z.TagName()
			in = string(name) == "script"
		case htmlx.EndTagToken:
			in = false
		case htmlx.TextToken:
			if in {
				b.Write(z.Text())
				b.WriteByte('\n')
			}
		}
	}
}

// hasuraSecret: a value that is not a placeholder and is random enough to be a
// real secret.
func hasuraSecret(v string) bool {
	low := strings.ToLower(v)
	for _, w := range baasHasuraPlaceholder {
		if strings.Contains(low, w) {
			return false
		}
	}
	return distinctBytes([]byte(v)) >= 8 && shannon(v) >= 3
}
