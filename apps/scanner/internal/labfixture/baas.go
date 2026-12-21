package labfixture

import (
	"encoding/base64"
	"encoding/json"
	"sort"
)

// BaaS fixtures for baas_config (docs/checks/baas_config.md):
// Supabase API keys in both documented forms and a Firebase web API key, all
// derived from a seed like the credential kinds. They live apart from
// generators because repo_secrets has no rule for them (Kinds lists only the
// kinds repo_secrets must find); Secret serves both maps. None is a real key:
// the JWT signatures are random bytes, so no Supabase project accepts them.
//
// Claim shapes follow Supabase's JWT claims reference (guides/auth/jwt-fields):
// anon and service_role tokens carry iss "supabase", a 20-character project
// ref, role, iat and exp; a user token has role "authenticated".
var baasGenerators = map[string]func(seed string) string{
	"supabase_ref":                       supabaseRef,
	"supabase_service_role_jwt":          func(s string) string { return supabaseKeyJWT(s, "service_role", baasIAT, baasExpFuture) },
	"supabase_anon_jwt":                  func(s string) string { return supabaseKeyJWT(s, "anon", baasIAT, baasExpFuture) },
	"supabase_expired_service_role_jwt":  func(s string) string { return supabaseKeyJWT(s, "service_role", baasIATPast, baasExpPast) },
	"supabase_authenticated_jwt":         supabaseUserJWT,
	"supabase_garbage_jwt":               garbageJWT,
	"supabase_secret_key":                func(s string) string { return "sb_" + "secret_" + Chars(s, alnum, 31) },
	"supabase_publishable_key":           func(s string) string { return "sb_" + "publishable_" + Chars(s, alnum, 31) },
	"firebase_api_key":                   func(s string) string { return "AI" + "za" + Chars(s, alnum+"_-", 35) },
	"supabase_access_token":              func(s string) string { return "sb" + "p_" + Chars(s, hexLower, 40) },
	"supabase_service_role_jwt_noexpiry": func(s string) string { return supabaseKeyJWT(s, "service_role", baasIAT, 0) },
	// Hasura's admin secret is any string the owner picks: a random one here.
	"hasura_admin_secret": func(s string) string { return Chars(s+"hasura", alnum, 32) },
}

const (
	baasIAT       = 1700000000 // 2023-11-14
	baasExpFuture = 2015000000 // 2033-11-07: Supabase keys are long-lived
	baasIATPast   = 1500000000 // 2017-07-14
	baasExpPast   = 1600000000 // 2020-09-13: expired
)

const lowerAlpha = "abcdefghijklmnopqrstuvwxyz"

// supabaseRef is a project ref: 20 lower-case letters (the docs' example
// "abcdefghijklmnopqrst" has that shape).
func supabaseRef(seed string) string { return Chars(seed+"ref", lowerAlpha, 20) }

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// jwtOf builds header.payload.signature with a random 32-byte (HS256-sized)
// signature: shaped like a key, valid for nothing.
func jwtOf(seed string, claims map[string]any) string {
	h, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	p, _ := json.Marshal(claims)
	sig := []byte(Chars(seed+"sig", b64, 32))
	return b64url(h) + "." + b64url(p) + "." + b64url(sig)
}

// supabaseKeyJWT is a legacy anon / service_role API key for the project
// supabaseRef(seed). exp 0 leaves the claim out.
func supabaseKeyJWT(seed, role string, iat, exp int64) string {
	c := map[string]any{"iss": "supabase", "ref": supabaseRef(seed), "role": role, "iat": iat}
	if exp != 0 {
		c["exp"] = exp
	}
	return jwtOf(seed+role, c)
}

// supabaseUserJWT is a signed-in user's access token (role authenticated).
func supabaseUserJWT(seed string) string {
	return jwtOf(seed+"user", map[string]any{
		"iss": "https://" + supabaseRef(seed) + ".supabase.co/auth/v1", "sub": Chars(seed+"sub", hexLower, 32),
		"role": "authenticated", "aud": "authenticated", "iat": int64(baasIAT), "exp": int64(baasExpFuture),
	})
}

// garbageJWT has a JWT's outline (eyJ... dots) but its segments are random
// base64url that do not decode to JSON.
func garbageJWT(seed string) string {
	u := alnum + "-_"
	return "eyJ" + Chars(seed+"h", u, 30) + ".eyJ" + Chars(seed+"p", u, 60) + "." + Chars(seed+"s", u, 43)
}

// BaaSKinds lists the BaaS fixture kinds (sorted).
func BaaSKinds() []string {
	out := make([]string, 0, len(baasGenerators))
	for k := range baasGenerators {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
