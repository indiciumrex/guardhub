package checks

// cookie_depth (ADR-0007): cookie scoping problems beyond security_headers'
// missing Secure / HttpOnly / SameSite flags. It reads the Set-Cookie headers
// of the same cached GET of the origin root (no extra request).
//
//   - cookie_prefix_invalid: a cookie named __Secure-... without Secure, or
//     __Host-... without Secure, with a Path other than "/" or with a Domain
//     attribute. Browsers silently refuse such cookies (RFC 6265bis §4.1.3),
//     so the protection the name promises (or the session itself) is gone.
//   - cookie_domain_too_broad: a session cookie (name containing sess, sid,
//     auth, token or login; not a CSRF cookie) set with a Domain attribute
//     that the browser accepts. It is then sent to every subdomain of that
//     domain, so any subdomain (a forgotten staging host, a taken-over CNAME,
//     user content) can read it.
//   - cookie_samesite_none_insecure: a cookie with SameSite=None but no Secure
//     attribute. RFC 6265bis §5.5 requires SameSite=None to be Secure, and
//     browsers (Chrome 80+, Firefox, Safari) reject such a cookie outright, so
//     the cookie is never stored. This is distinct from security_headers'
//     "SameSite missing": the value is present but the combination is invalid.
//   - cookie_samesite_invalid: a cookie whose SameSite attribute has a value
//     that is not Strict, Lax or None (a typo such as SameSite=Strictt). The
//     author set a value on purpose, but browsers do not recognise it and fall
//     back to the default (Lax), so the intended policy is silently lost. Again
//     distinct from "SameSite missing": the attribute is present but unusable.
//
// Set-Cookie attributes alone decide every finding here (no request beyond the
// cached root GET, no cookie value is ever read or stored), so the results are
// deterministic and carry no false positives. A refused cookie (bad prefix, or
// SameSite=None without Secure) is reported once and its scope is not examined
// further, because the browser never stores it.
//
// A cookie the browser refuses because its Domain does not cover the host is
// not "too broad": it is never stored.

import (
	"context"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

// CookieDepth implements the cookie_depth check.
type CookieDepth struct{}

// ID implements Check.
func (CookieDepth) ID() string { return evidence.CheckCookieDepth }

// sessionCookieHints: name fragments of session identifiers (lower case).
var sessionCookieHints = []string{"sess", "sid", "auth", "token", "login"}

// sessionCookieNames is a FIXED, curated list of well-known session-cookie
// names (lower case, exact match). Unlike sessionCookieHints it is only used to
// enrich a finding's evidence (to point out that a rejected/misconfigured
// cookie is a login session), never to decide whether to report: the SameSite
// findings hold for any cookie, because the browser's handling does not depend
// on the name. Keeping the match exact avoids tagging an unrelated cookie.
var sessionCookieNames = map[string]bool{
	"sessionid":         true, // Django
	"phpsessid":         true, // PHP
	"jsessionid":        true, // Java / Jakarta EE
	"asp.net_sessionid": true, // ASP.NET
	"aspsessionid":      true, // classic ASP (prefix, see isSessionCookieName)
	"connect.sid":       true, // Express / connect
	"laravel_session":   true, // Laravel
	"ci_session":        true, // CodeIgniter
	"_session_id":       true, // Rails (older)
	"session":           true,
	"sessionkey":        true,
	"sid":               true,
}

// isSessionCookieName reports whether name is in the curated session list.
func isSessionCookieName(name string) bool {
	n := strings.ToLower(name)
	if sessionCookieNames[n] {
		return true
	}
	// classic ASP uses ASPSESSIONID<random>; match the fixed prefix only.
	return strings.HasPrefix(n, "aspsessionid")
}

type setCookie struct {
	name, domain, path, sameSite   string
	secure, hasDomain, hasSameSite bool
}

// parseSetCookie reads the name and the scoping attributes of one Set-Cookie
// header (RFC 6265bis §5.6: attribute names are case-insensitive, the last
// Domain/Path wins, a leading dot of Domain is ignored).
func parseSetCookie(raw string) (setCookie, bool) {
	parts := strings.Split(raw, ";")
	name, _, ok := strings.Cut(parts[0], "=")
	name = strings.TrimSpace(name)
	if !ok || name == "" {
		return setCookie{}, false
	}
	c := setCookie{name: name}
	for _, a := range parts[1:] {
		k, v, _ := strings.Cut(a, "=")
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "secure":
			c.secure = true
		case "path":
			c.path = v
		case "domain":
			if d := strings.ToLower(strings.TrimPrefix(v, ".")); d != "" {
				c.domain, c.hasDomain = d, true
			}
		case "samesite":
			// Keep the author's original-case value for the evidence/param; the
			// attribute value is never a cookie value, so it is safe to record.
			c.sameSite, c.hasSameSite = v, true
		}
	}
	return c, true
}

// prefixProblem returns why a prefixed cookie is refused by browsers ("" if not).
func (c setCookie) prefixProblem() string {
	switch {
	case strings.HasPrefix(c.name, "__Secure-"):
		if !c.secure {
			return "secure_missing"
		}
	case strings.HasPrefix(c.name, "__Host-"):
		switch {
		case !c.secure:
			return "secure_missing"
		case c.hasDomain:
			return "domain_set"
		case c.path != "/":
			return "path_not_root"
		}
	}
	return ""
}

// validSameSite holds the only SameSite values browsers recognise (lower case,
// RFC 6265bis §5.4.7 / §5.5). Anything else, if non-empty, is a misconfiguration.
var validSameSite = map[string]bool{"strict": true, "lax": true, "none": true}

// sameSiteRejectedInsecure reports whether the cookie carries SameSite=None
// without Secure, which browsers reject (so the cookie is never stored).
func (c setCookie) sameSiteRejectedInsecure() bool {
	return c.hasSameSite && strings.EqualFold(c.sameSite, "none") && !c.secure
}

// sameSiteInvalidValue returns the (non-empty) SameSite value the browser does
// not recognise, or "" when SameSite is absent, empty, or one of the valid
// values. An empty value ("SameSite" with no "=") is left to security_headers'
// cookie_flags_missing, which already treats it as a missing SameSite.
func (c setCookie) sameSiteInvalidValue() string {
	if !c.hasSameSite {
		return ""
	}
	v := strings.TrimSpace(c.sameSite)
	if v == "" || validSameSite[strings.ToLower(v)] {
		return ""
	}
	return v
}

func isSessionCookie(name string) bool {
	n := strings.ToLower(name)
	if csrfCookieNames[n] || strings.Contains(n, "csrf") || strings.Contains(n, "xsrf") {
		return false
	}
	for _, h := range sessionCookieHints {
		if strings.Contains(n, h) {
			return true
		}
	}
	return false
}

// domainAccepted: the browser stores a cookie with this Domain for host (the
// host is the domain or under it, and the domain is not a public suffix).
func domainAccepted(domain, host string) bool {
	if domain != host && !strings.HasSuffix(host, "."+domain) {
		return false
	}
	suffix, _ := publicsuffix.PublicSuffix(domain)
	return suffix != domain
}

// Run implements Check.
func (c CookieDepth) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	f := newFetcher(t)
	resp, err := f.get(ctx, "/")
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, f.done()
	}
	host := strings.ToLower(resp.URL.Hostname())
	var out []evidence.Finding
	seen := map[string]bool{}
	for _, raw := range resp.Header.Values("Set-Cookie") {
		ck, ok := parseSetCookie(raw)
		if !ok || seen[ck.name] {
			continue
		}
		seen[ck.name] = true
		loc := resp.URL.String() + "#set-cookie=" + ck.name
		payload := "Set-Cookie: " + maskCookie(raw)
		if why := ck.prefixProblem(); why != "" {
			out = append(out, evidence.New(c.ID(), "cookie_prefix_invalid",
				map[string]string{"cookie_name": evidence.Truncate(ck.name, 100), "reason": why},
				evidence.KindHttpHeader, loc, payload+"\nBrowsers refuse this cookie: "+prefixReasonText[why]))
			continue // a refused cookie is never stored, so its scope does not matter
		}
		if ck.sameSiteRejectedInsecure() {
			note := payload + "\nSameSite=None requires the Secure attribute (RFC 6265bis §5.5); without it browsers reject the cookie, so it is never stored."
			if isSessionCookieName(ck.name) {
				note += " This is a session cookie, so users cannot stay signed in."
			}
			out = append(out, evidence.New(c.ID(), "cookie_samesite_none_insecure",
				map[string]string{"cookie_name": evidence.Truncate(ck.name, 100)},
				evidence.KindHttpHeader, loc, note))
			continue // rejected by the browser, so its scope does not matter either
		}
		if v := ck.sameSiteInvalidValue(); v != "" {
			out = append(out, evidence.New(c.ID(), "cookie_samesite_invalid",
				map[string]string{"cookie_name": evidence.Truncate(ck.name, 100), "value": evidence.Truncate(v, 50)},
				evidence.KindHttpHeader, loc,
				payload+"\nSameSite="+evidence.Truncate(v, 50)+" is not a recognised value (Strict, Lax or None); browsers ignore it and fall back to Lax."))
			// not refused: the cookie is still stored, so fall through to the scope check.
		}
		if ck.hasDomain && isSessionCookie(ck.name) && domainAccepted(ck.domain, host) {
			out = append(out, evidence.New(c.ID(), "cookie_domain_too_broad",
				map[string]string{"cookie_name": evidence.Truncate(ck.name, 100), "domain": evidence.Truncate(ck.domain, 200)},
				evidence.KindHttpHeader, loc, payload+"\nWith Domain="+ck.domain+", browsers send this cookie to "+ck.domain+" and every subdomain of it."))
		}
	}
	return out, nil
}

var prefixReasonText = map[string]string{
	"secure_missing": "the __Secure-/__Host- prefix requires the Secure attribute.",
	"domain_set":     "the __Host- prefix forbids a Domain attribute.",
	"path_not_root":  "the __Host- prefix requires Path=/.",
}
