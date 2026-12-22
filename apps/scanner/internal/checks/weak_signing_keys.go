package checks

// weak_signing_keys: session cookies and login tokens signed with a key anyone
// can look up, because it was copied from a framework's documentation or left
// at a placeholder (docs/checks/weak_signing_keys.md).
//
// It reads the Set-Cookie headers of the home page (the cached GET every check
// shares) and of the login page the home page links to: at most one request of
// its own. Everything else is arithmetic on the scanner: for each signed cookie
// it computes the signature every key of knownSigningKeys would give and
// compares. Nothing is forged and no cookie is ever sent to the site.
//
// A finding is a match of a 160-bit or longer HMAC, so it cannot be a
// coincidence: the site does use that key.
//
//   - jwt_key_known: a JWT (HS256, HS384, HS512).
//   - session_key_known: a cookie whose CONTENT is protected by the signature
//     only (Flask, Django's signed_cookies sessions, Express cookie-session and
//     Koa, Rack::Session::Cookie and Rails 3). Whoever knows the key writes
//     their own session.
//   - session_id_key_known: express-session and cookie-parser. The signature
//     only protects a random id or a value, so this alone lets nobody in.
//
// Tokens in page text are not read: documentation quotes example tokens.

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // the algorithm Flask, Keygrip and Django before 3.1 sign with; verified, not chosen
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"hash"
	"net/url"
	"regexp"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// WeakSigningKeys implements the weak_signing_keys check.
type WeakSigningKeys struct{}

// ID implements Check.
func (WeakSigningKeys) ID() string { return evidence.CheckWeakSigningKeys }

// maxSignedCookies caps the cookies judged per page.
const maxSignedCookies = 30

// knownSigningKeys: keys published in the frameworks' own documentation, and
// the placeholders projects ship in their example settings. source goes into
// the evidence instead of the key.
var knownSigningKeys = []struct{ source, key string }{
	{"the example key of express-session's README", "keyboard cat"},
	{"the example key of Express' auth example", "shhhh, very secret"},
	{"the example key of cookie-session's README", "key1"},
	{"the example key of cookie-session's README", "key2"},
	{"the example key of jsonwebtoken's README", "shhhhh"},
	{"the example key of Flask's tutorial", "dev"},
	{"the example key of Flask's quickstart", "_5#y2L\"F4Q8z\n\xec]/"},
	{"the example key of Flask's older quickstart", "A0Zr98j/3yX R~XHH!jmN]LWX/,?RT"},
	{"the example key of Flask's configuration guide", "192b9bdd22ab9ed4d12e236c78afcb9a393ec15f71bbf5dc987d54727823bcbf"},
	{"the example key of Flask's configuration guide", "5f352379324c22463451387a0aec5d2f"},
	{"the example key of FastAPI's security tutorial", "09d25e094faa6ca2556c818166b7a9563b93f7099f6f0f4caa6cf63b88e8d3e7"},
	{"the example key of jwt.io", "your-256-bit-secret"},
	{"the example key of jwt.io", "your-384-bit-secret"},
	{"the example key of jwt.io", "your-512-bit-secret"},
	{"the example key of jwt.io", "a-string-secret-at-least-256-bits-long"},
	{"the example key of Supabase's self-hosting guide", "your-super-secret-jwt-token-with-at-least-32-characters-long"},
	{"the default key of Supabase's local setup", "super-secret-jwt-token-with-at-least-32-characters-long"},
	{"the default key of the mongo-express image", "sessionsecret"},
	{"the default key of the mongo-express image", "cookiesecret"},
	{"the example key of mongo-express' README", "yoursessionsecret"},
	{"the example key of mongo-express' README", "yourcookiesecret"},
	{"a common placeholder", "secret"},
	{"a common placeholder", "secret!"},
	{"a common placeholder", "secretkey"},
	{"a common placeholder", "secretKey"},
	{"a common placeholder", "secret-key"},
	{"a common placeholder", "secret key"},
	{"a common placeholder", "secret_key"},
	{"a common placeholder", "supersecret"},
	{"a common placeholder", "super secret key"},
	{"a common placeholder", "super-secret-key"},
	{"a common placeholder", "mysecret"},
	{"a common placeholder", "my-secret"},
	{"a common placeholder", "my secret"},
	{"a common placeholder", "mysecretkey"},
	{"a common placeholder", "your-secret-key"},
	{"a common placeholder", "your_secret_key"},
	{"a common placeholder", "your secret key"},
	{"a common placeholder", "your-secret"},
	{"a common placeholder", "session secret"},
	{"a common placeholder", "development key"},
	{"a common placeholder", "hard to guess string"},
	{"a common placeholder", "you-will-never-guess"},
	{"a common placeholder", "changeme"},
	{"a common placeholder", "change_me"},
	{"a common placeholder", "change-me"},
	{"a common placeholder", "changethis"},
	{"a common placeholder", "password"},
	{"a common placeholder", "test"},
}

// loginLinkRe finds the home page's link to its login page.
var loginLinkRe = regexp.MustCompile(`(?i)<a\s[^>]*?href\s*=\s*["']?([^"'\s>]*?[/_.-]?\b(?:log-?in|sign-?in)\b[^"'\s>]*)`)

// Run implements Check.
func (c WeakSigningKeys) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	f := newFetcher(t)
	root, err := f.get(ctx, "/")
	if err != nil {
		return nil, err
	}
	if root == nil {
		return nil, f.done()
	}
	var out []evidence.Finding
	seen := map[string]bool{}
	c.judge(root, seen, &out)
	if login, ok := loginPage(root); ok {
		resp, err := f.getURL(ctx, login.String())
		if err != nil {
			return out, err
		}
		if resp != nil {
			c.judge(resp, seen, &out)
		}
	}
	return out, nil
}

// loginPage returns the first same-origin login link of the home page.
func loginPage(root *probe.Response) (*url.URL, bool) {
	if root.StatusCode != 200 || root.RedirectRefused || !isHTMLDocument(root) {
		return nil, false
	}
	for _, m := range loginLinkRe.FindAllSubmatch(root.Body, 5) {
		u, ok := sameOrigin(root.URL, strings.ReplaceAll(string(m[1]), "&amp;", "&"))
		if ok && u.Path != root.URL.Path {
			return u, true
		}
	}
	return nil, false
}

// judge reports the cookies of resp signed with a known key, once per name.
func (c WeakSigningKeys) judge(resp *probe.Response, seen map[string]bool, out *[]evidence.Finding) {
	raws := resp.Header.Values("Set-Cookie")
	values := map[string]string{}
	var order []string
	for _, raw := range raws {
		pair, _, _ := strings.Cut(raw, ";")
		name, value, ok := strings.Cut(pair, "=")
		name, value = strings.TrimSpace(name), strings.Trim(strings.TrimSpace(value), `"`)
		if !ok || name == "" || value == "" {
			continue
		}
		if _, dup := values[name]; !dup {
			order = append(order, name)
		}
		values[name] = value // the browser keeps the last one
	}
	if len(order) > maxSignedCookies {
		order = order[:maxSignedCookies]
	}
	for _, name := range order {
		if seen[name] {
			continue
		}
		s, ok := signedCookie(name, values[name], values[name+".sig"])
		if !ok {
			continue
		}
		source, ok := s.knownKey()
		if !ok {
			continue
		}
		seen[name] = true
		*out = append(*out, evidence.New(c.ID(), s.finding,
			map[string]string{"cookie_name": evidence.Truncate(name, 100), "framework": s.framework},
			evidence.KindHttpHeader, resp.URL.String()+"#set-cookie="+name,
			"Set-Cookie: "+evidence.Truncate(name, 100)+"="+evidence.MaskSecret(values[name])+
				"\nIts signature ("+s.algorithm+", "+s.framework+") matches "+source+"."))
	}
}

// signed is one cookie split into what was signed and the signature.
type signed struct {
	finding, framework, algorithm string
	message, sig                  []byte
	// mac is the signature of message under key.
	mac func(key, message []byte) []byte
}

// knownKey returns where the key that signed s is published.
func (s signed) knownKey() (string, bool) {
	for _, k := range knownSigningKeys {
		if hmac.Equal(s.mac([]byte(k.key), s.message), s.sig) {
			return k.source, true
		}
	}
	return "", false
}

func hmacWith(h func() hash.Hash, key, message []byte) []byte {
	m := hmac.New(h, key)
	m.Write(message)
	return m.Sum(nil)
}

func plainMAC(h func() hash.Hash) func(key, message []byte) []byte {
	return func(key, message []byte) []byte { return hmacWith(h, key, message) }
}

// signedCookie recognises the signed formats by their shape and signature
// length. sigCookie is the value of "<name>.sig" on the same response.
func signedCookie(name, value, sigCookie string) (signed, bool) {
	for _, parse := range []func(string) (signed, bool){jwtCookie, expressCookie, djangoCookie, flaskCookie, rackCookie} {
		if s, ok := parse(value); ok {
			return s, true
		}
	}
	return cookieSession(name, value, sigCookie)
}

func decodeURL64(s string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	return b, err == nil
}

// jwtCookie: header.payload.signature (RFC 7519), maybe after "Bearer ".
func jwtCookie(value string) (signed, bool) {
	if v, err := url.PathUnescape(value); err == nil {
		value = v
	}
	value = strings.TrimPrefix(strings.TrimPrefix(value, "Bearer "), "bearer ")
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return signed{}, false
	}
	head, ok := decodeURL64(parts[0])
	var h struct {
		Alg string `json:"alg"`
	}
	if !ok || json.Unmarshal(head, &h) != nil {
		return signed{}, false
	}
	algs := map[string]func() hash.Hash{"HS256": sha256.New, "HS384": sha512.New384, "HS512": sha512.New}
	alg, known := algs[h.Alg]
	sig, ok := decodeURL64(parts[2])
	if !known || !ok || len(sig) != alg().Size() {
		return signed{}, false
	}
	return signed{"jwt_key_known", "JWT", h.Alg, []byte(parts[0] + "." + parts[1]), sig, plainMAC(alg)}, true
}

// expressCookie: "s:" + value + "." + base64(HMAC-SHA256) without padding
// (cookie-signature, used by express-session and cookie-parser).
func expressCookie(value string) (signed, bool) {
	v, err := url.PathUnescape(value)
	if err != nil || !strings.HasPrefix(v, "s:") {
		return signed{}, false
	}
	v = v[2:]
	i := strings.LastIndexByte(v, '.')
	if i <= 0 {
		return signed{}, false
	}
	sig, err := base64.RawStdEncoding.DecodeString(v[i+1:])
	if err != nil || len(sig) != sha256.Size {
		return signed{}, false
	}
	return signed{"session_id_key_known", "Express", "HMAC SHA-256", []byte(v[:i]), sig, plainMAC(sha256.New)}, true
}

// djangoCookie: payload:timestamp:signature of django.core.signing.dumps with
// the salt of the signed_cookies session backend. SHA-1 before Django 3.1.
func djangoCookie(value string) (signed, bool) {
	const keySalt = "django.contrib.sessions.backends.signed_cookies" + "signer"
	parts := strings.Split(value, ":")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return signed{}, false
	}
	sig, ok := decodeURL64(parts[2])
	if !ok {
		return signed{}, false
	}
	s := signed{finding: "session_key_known", framework: "Django", message: []byte(parts[0] + ":" + parts[1]), sig: sig}
	switch len(sig) {
	case sha256.Size:
		s.algorithm = "HMAC SHA-256"
		s.mac = func(key, message []byte) []byte {
			k := sha256.Sum256(append([]byte(keySalt), key...))
			return hmacWith(sha256.New, k[:], message)
		}
	case sha1.Size:
		s.algorithm = "HMAC SHA-1"
		s.mac = func(key, message []byte) []byte {
			k := sha1.Sum(append([]byte(keySalt), key...)) //nolint:gosec // Django's scheme, verified only
			return hmacWith(sha1.New, k[:], message)
		}
	default:
		return signed{}, false
	}
	return s, true
}

// flaskCookie: payload.timestamp.signature of itsdangerous'
// URLSafeTimedSerializer with Flask's salt; a compressed payload starts with ".".
func flaskCookie(value string) (signed, bool) {
	i := strings.LastIndexByte(value, '.')
	if i <= 0 || strings.Count(strings.TrimPrefix(value, "."), ".") != 2 {
		return signed{}, false
	}
	sig, ok := decodeURL64(value[i+1:])
	if !ok || len(sig) != sha1.Size {
		return signed{}, false
	}
	return signed{"session_key_known", "Flask", "HMAC SHA-1", []byte(value[:i]), sig, func(key, message []byte) []byte {
		return hmacWith(sha1.New, hmacWith(sha1.New, key, []byte("cookie-session")), message)
	}}, true
}

// rackCookie: Rack::Session::Cookie (Rack 2, Sinatra) and Rails 3's cookie
// store: URL-escaped base64 session data + "--" + hex HMAC-SHA1 of that data
// with the secret itself. The data is a Marshal or JSON dump of the session, so
// whoever knows the secret writes their own (with Marshal, objects too).
func rackCookie(value string) (signed, bool) {
	v, err := url.QueryUnescape(value)
	if err != nil {
		return signed{}, false
	}
	i := strings.LastIndex(v, "--")
	if i <= 0 || len(v)-i-2 != 2*sha1.Size {
		return signed{}, false
	}
	sig, err := hex.DecodeString(v[i+2:])
	if err != nil {
		return signed{}, false
	}
	data := v[:i]
	if _, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(data, "\n", "")); err != nil {
		return signed{}, false
	}
	return signed{"session_key_known", "Rack", "HMAC SHA-1", []byte(data), sig, plainMAC(sha1.New)}, true
}

// cookieSession: "<name>" holds base64(JSON), "<name>.sig" Keygrip's
// base64url(HMAC-SHA1("<name>=<value>")) (Express cookie-session, Koa).
func cookieSession(name, value, sigCookie string) (signed, bool) {
	if sigCookie == "" {
		return signed{}, false
	}
	sig, ok := decodeURL64(sigCookie)
	if !ok || len(sig) != sha1.Size {
		return signed{}, false
	}
	content, err := base64.StdEncoding.DecodeString(value)
	var session map[string]any
	if err != nil || json.Unmarshal(content, &session) != nil {
		return signed{}, false
	}
	return signed{"session_key_known", "cookie-session", "HMAC SHA-1", []byte(name + "=" + value), sig, plainMAC(sha1.New)}, true
}
