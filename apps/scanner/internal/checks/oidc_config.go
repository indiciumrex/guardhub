package checks

// oidc_config: what a site's own login server (OpenID Connect / OAuth 2.0)
// publishes about itself (docs/checks/oidc_config.md). It reads the discovery
// document and, when that is served by the same origin, the key set it names. No login is started and no token is requested.
//
//   - oidc_private_key_published: the public key set holds a private key. For
//     RSA, EC and Ed25519 keys this is proved offline: the private part must
//     belong to the public part next to it.
//   - oidc_weak_signing_key: an RSA signing key under 2048 bits (RFC 7518 §3.3).
//   - oidc_endpoint_insecure: the document, read over https, sends browsers or
//     apps to http:// addresses (OpenID Connect Discovery 1.0 §3, RFC 8414 §2).
//   - oidc_pkce_s256_missing: PKCE methods are listed without S256, which every
//     server that supports PKCE must implement (RFC 7636 §4.2).
//   - oidc_alg_none_advertised: "none" is listed for client authentication
//     (Discovery §3, RFC 8414 §2: it must not be).
//
// The document is looked for at the two standard addresses, then at Keycloak's
// default realm: at most five GETs.
//
// A document whose issuer is another host describes somebody else's server and
// is ignored.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// OIDCConfig implements the oidc_config check.
type OIDCConfig struct{}

// ID implements Check.
func (OIDCConfig) ID() string { return evidence.CheckOidcConfig }

const (
	oidcMaxKeys    = 20   // key sets hold two or three
	oidcMaxRSABits = 8192 // bounds the proof's arithmetic
	oidcMinRSABits = 2048
)

// oidcPaths: OpenID Connect Discovery 1.0 §4 and RFC 8414 §3, then Keycloak's
// default realm (its current and its pre-17 "/auth" address). Each is asked
// for only when the ones before it have no usable document.
var oidcPaths = []string{
	"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server",
	"/realms/master/.well-known/openid-configuration", "/auth/realms/master/.well-known/openid-configuration",
}

// oidcClientAuthAlgs list the algorithms a client may sign its own
// authentication with (private_key_jwt, client_secret_jwt). "none" must not be
// among them (OpenID Connect Discovery 1.0 §3, RFC 8414 §2): an unsigned
// assertion would let anyone authenticate as any client. "none" in the ID token
// or request object lists is allowed by the same documents and not reported.
var oidcClientAuthAlgs = []string{
	"token_endpoint_auth_signing_alg_values_supported",
	"introspection_endpoint_auth_signing_alg_values_supported",
	"revocation_endpoint_auth_signing_alg_values_supported",
}

// oidcEndpoints are the addresses browsers and apps send logins, codes,
// tokens or client secrets to, or fetch keys from. The issuer is a name, not
// an address anything is sent to, so it is not one of them.
var oidcEndpoints = []string{
	"authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri", "registration_endpoint",
	"end_session_endpoint", "introspection_endpoint", "revocation_endpoint", "device_authorization_endpoint",
	"pushed_authorization_request_endpoint",
}

var oidcKidRe = regexp.MustCompile(`^[A-Za-z0-9._:=+/-]{1,64}$`)

type jwk struct {
	Kty, Use, Kid, Crv string
	N, E, D, X, Y, K   string
}

// Run implements Check.
func (c OIDCConfig) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	f := newFetcher(t)
	for _, path := range oidcPaths {
		resp, err := f.get(ctx, path)
		if err != nil {
			return nil, err
		}
		doc := oidcDocument(resp)
		if doc == nil {
			continue
		}
		out := append(c.insecureEndpoints(resp, doc), c.pkce(resp, doc)...)
		out = append(out, c.noneAlg(resp, doc)...)
		keysURL, ok := sameOrigin(resp.URL, oidcString(doc, "jwks_uri"))
		if !ok || oidcString(doc, "jwks_uri") == "" {
			return out, nil
		}
		keys, err := f.getURL(ctx, keysURL.String())
		if err != nil {
			return out, err
		}
		return append(out, c.keys(keys)...), nil
	}
	return nil, f.done()
}

// oidcDocument parses a server's metadata; nil unless it is JSON that names
// this host as its issuer and has a login or token address.
func oidcDocument(r *probe.Response) map[string]json.RawMessage {
	if r == nil || r.StatusCode != 200 || r.RedirectRefused || r.Truncated || looksLikeHTML(r.Body) {
		return nil
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(r.Body, &doc) != nil {
		return nil
	}
	iss, err := url.Parse(oidcString(doc, "issuer"))
	if err != nil || (iss.Scheme != "https" && iss.Scheme != "http") || !strings.EqualFold(iss.Hostname(), r.URL.Hostname()) {
		return nil
	}
	if oidcString(doc, "authorization_endpoint") == "" && oidcString(doc, "token_endpoint") == "" {
		return nil
	}
	return doc
}

// oidcString returns a member's string value, "" when it is absent or not a string.
func oidcString(doc map[string]json.RawMessage, name string) string {
	var s string
	if json.Unmarshal(doc[name], &s) != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func (c OIDCConfig) insecureEndpoints(r *probe.Response, doc map[string]json.RawMessage) []evidence.Finding {
	if r.URL.Scheme != "https" {
		return nil // the whole site is unencrypted: tls_cert's finding
	}
	var names, lines []string
	for _, name := range oidcEndpoints {
		u, err := url.Parse(oidcString(doc, name))
		if err != nil || u.Scheme != "http" || u.Hostname() == "" || loopbackHost(u.Hostname()) {
			continue
		}
		names = append(names, name)
		lines = append(lines, fmt.Sprintf("%q: %q", name, evidence.Truncate("http://"+u.Host+u.Path, 160)))
	}
	if len(names) == 0 {
		return nil
	}
	return []evidence.Finding{evidence.New(c.ID(), "oidc_endpoint_insecure",
		map[string]string{"endpoints": strings.Join(names, ", "), "count": fmt.Sprint(len(names))},
		evidence.KindHttpResponse, r.URL.String(), strings.Join(lines, "\n"))}
}

func loopbackHost(h string) bool {
	ip := net.ParseIP(h)
	return strings.EqualFold(h, "localhost") || (ip != nil && ip.IsLoopback())
}

// pkce: only a list that is there can be wrong; a server that leaves it out
// says nothing about PKCE.
func (c OIDCConfig) pkce(r *probe.Response, doc map[string]json.RawMessage) []evidence.Finding {
	var methods []string
	if json.Unmarshal(doc["code_challenge_methods_supported"], &methods) != nil || len(methods) == 0 {
		return nil
	}
	for _, m := range methods {
		if m == "S256" {
			return nil
		}
	}
	list := evidence.Truncate(strings.Join(methods, ", "), 80)
	return []evidence.Finding{evidence.New(c.ID(), "oidc_pkce_s256_missing", map[string]string{"methods": list},
		evidence.KindHttpResponse, r.URL.String(), "code_challenge_methods_supported: "+list)}
}

// noneAlg: the server lists "none" for client authentication.
func (c OIDCConfig) noneAlg(r *probe.Response, doc map[string]json.RawMessage) []evidence.Finding {
	var fields []string
	for _, name := range oidcClientAuthAlgs {
		var algs []string
		if json.Unmarshal(doc[name], &algs) != nil {
			continue
		}
		for _, a := range algs {
			if a == "none" {
				fields = append(fields, name)
				break
			}
		}
	}
	if fields == nil {
		return nil
	}
	lines := make([]string, len(fields))
	for i, f := range fields {
		lines[i] = fmt.Sprintf("%s lists \"none\"", f)
	}
	return []evidence.Finding{evidence.New(c.ID(), "oidc_alg_none_advertised",
		map[string]string{"fields": strings.Join(fields, ", ")},
		evidence.KindHttpResponse, r.URL.String(), strings.Join(lines, "\n"))}
}

// keys judges the published key set. Private values never reach the evidence.
func (c OIDCConfig) keys(r *probe.Response) []evidence.Finding {
	if r == nil || r.StatusCode != 200 || r.RedirectRefused || r.Truncated {
		return nil
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if json.Unmarshal(r.Body, &set) != nil {
		return nil
	}
	if len(set.Keys) > oidcMaxKeys {
		set.Keys = set.Keys[:oidcMaxKeys]
	}
	var private, weak []string
	var privateType string
	smallest := 0
	for _, raw := range set.Keys {
		var k jwk
		if json.Unmarshal(raw, &k) != nil {
			continue
		}
		if kind := k.private(); kind != "" {
			if private == nil {
				privateType = kind
			}
			private = append(private, kind+" key"+k.label()+": private part present (not shown)")
		}
		if bits := k.rsaBits(); bits >= 256 && bits < oidcMinRSABits && k.Use != "enc" {
			if smallest == 0 || bits < smallest {
				smallest = bits
			}
			weak = append(weak, fmt.Sprintf("RSA key%s: %d bits", k.label(), bits))
		}
	}
	var out []evidence.Finding
	if private != nil {
		out = append(out, evidence.New(c.ID(), "oidc_private_key_published",
			map[string]string{"key_type": privateType, "count": fmt.Sprint(len(private))},
			evidence.KindHttpResponse, r.URL.String(), strings.Join(private, "\n")))
	}
	if weak != nil {
		out = append(out, evidence.New(c.ID(), "oidc_weak_signing_key",
			map[string]string{"bits": fmt.Sprint(smallest), "count": fmt.Sprint(len(weak))},
			evidence.KindHttpResponse, r.URL.String(), strings.Join(weak, "\n")))
	}
	return out
}

func (k jwk) label() string {
	if !oidcKidRe.MatchString(k.Kid) {
		return ""
	}
	return " " + k.Kid
}

// jwkBytes decodes a base64url member (RFC 7518 §2), nil when it is not one.
func jwkBytes(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil || len(b) == 0 {
		return nil
	}
	return b
}

// rsaBits is the size of an RSA key's modulus, 0 when k is not a usable one.
func (k jwk) rsaBits() int {
	n := new(big.Int).SetBytes(jwkBytes(k.N))
	if k.Kty != "RSA" || n.Bit(0) == 0 || jwkBytes(k.E) == nil { // a product of two large primes is odd
		return 0
	}
	return n.BitLen()
}

// private names the kind of private key k holds, "" when it holds none.
func (k jwk) private() string {
	d := jwkBytes(k.D)
	switch k.Kty {
	case "RSA":
		if d != nil && k.rsaPrivate(d) {
			return "RSA"
		}
	case "EC":
		curve := map[string]ecdh.Curve{"P-256": ecdh.P256(), "P-384": ecdh.P384(), "P-521": ecdh.P521()}[k.Crv]
		if d == nil || curve == nil {
			return ""
		}
		key, err := curve.NewPrivateKey(d)
		if err == nil && bytes.Equal(key.PublicKey().Bytes(), append(append([]byte{4}, jwkBytes(k.X)...), jwkBytes(k.Y)...)) {
			return "EC"
		}
	case "OKP":
		if k.Crv == "Ed25519" && len(d) == ed25519.SeedSize {
			pub, _ := ed25519.NewKeyFromSeed(d).Public().(ed25519.PublicKey)
			if bytes.Equal(pub, jwkBytes(k.X)) {
				return "Ed25519"
			}
		}
	case "oct":
		// A shared secret has no public half to compare with: it must be long
		// enough for a signature and not a filler value.
		if secret := jwkBytes(k.K); len(secret) >= 16 && distinctBytes(secret) >= 8 {
			return "HMAC"
		}
	}
	return ""
}

// rsaPrivate reports whether d undoes the public exponent: (2^e)^d = 2 mod n.
func (k jwk) rsaPrivate(d []byte) bool {
	n, e, priv := new(big.Int).SetBytes(jwkBytes(k.N)), new(big.Int).SetBytes(jwkBytes(k.E)), new(big.Int).SetBytes(d)
	bits := k.rsaBits()
	if bits < 256 || bits > oidcMaxRSABits || e.Cmp(big.NewInt(3)) < 0 || e.BitLen() > 64 ||
		priv.BitLen() < 128 || priv.BitLen() > bits {
		return false
	}
	two := big.NewInt(2)
	return new(big.Int).Exp(new(big.Int).Exp(two, e, n), priv, n).Cmp(two) == 0
}

func distinctBytes(b []byte) int {
	seen := map[byte]bool{}
	for _, x := range b {
		seen[x] = true
	}
	return len(seen)
}
