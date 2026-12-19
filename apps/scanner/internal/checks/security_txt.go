package checks

// security_txt: the file that tells people where to report a security problem
// (RFC 9116). Read-only: one GET of /.well-known/security.txt, and one of the
// legacy /security.txt only when the first is not there. Reported:
//
//   - security_txt_missing: neither address serves the file;
//   - security_txt_legacy_location: only /security.txt serves it (RFC 9116 §3
//     requires /.well-known/security.txt);
//   - security_txt_contact_missing: the file has no Contact field (§2.5.3);
//   - security_txt_expires_invalid: no Expires field, more than one, or a value
//     that is not an RFC 3339 date and time (§2.5.5);
//   - security_txt_expired: the one Expires date has passed, so readers must not
//     rely on the file any more (§2.5.5).
//
// An answer proves the file is absent only when it is a 404/410, or a 200 that
// is not a security.txt (a catch-all page). Anything else (401, 403, 429, 5xx, a
// redirect to another host, no answer) says nothing about the file, so nothing
// is reported. The file's content is judged by its fields alone, the signature
// of a signed file is not verified, and no contact is ever written to.

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

const (
	securityTxtPath       = "/.well-known/security.txt"
	securityTxtLegacyPath = "/security.txt"
)

// SecurityTxt implements the security_txt check.
type SecurityTxt struct {
	Now func() time.Time // nil = time.Now (tests)
}

// ID implements Check.
func (SecurityTxt) ID() string { return evidence.CheckSecurityTxt }

// securityTxtFields are the registered field names (RFC 9116 §2.5 and the IANA
// registry's CSAF), lower case: field names are case-insensitive.
var securityTxtFields = map[string]bool{
	"acknowledgments": true, "canonical": true, "contact": true, "csaf": true, "encryption": true,
	"expires": true, "hiring": true, "policy": true, "preferred-languages": true,
}

// securityTxt holds the non-empty values of the two required fields.
type securityTxt struct {
	contacts, expires []string
}

// parseSecurityTxt reads body as a security.txt; false when no line is a
// registered field. Comments are skipped, and of an OpenPGP cleartext-signed
// file (§2.3) only the signed text is read.
func parseSecurityTxt(body []byte) (securityTxt, bool) {
	var s securityTxt
	known, signed := false, false
	for _, line := range strings.Split(string(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))), "\n") {
		line = strings.TrimRight(line, " \t\r")
		if line == "-----BEGIN PGP SIGNED MESSAGE-----" {
			signed = true
			continue
		}
		if signed {
			if line == "-----BEGIN PGP SIGNATURE-----" {
				break
			}
			line = strings.TrimPrefix(line, "- ") // dash-escaping (RFC 4880 §7.1)
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name, value = strings.ToLower(strings.TrimRight(name, " \t")), strings.TrimSpace(value)
		if !ok || !securityTxtFields[name] {
			continue
		}
		known = true
		switch {
		case value == "": // an empty field gives nobody an address or a date
		case name == "contact":
			s.contacts = append(s.contacts, value)
		case name == "expires":
			s.expires = append(s.expires, value)
		}
	}
	return s, known
}

// parseExpires reads an RFC 3339 date-time; "t" and "z" may be lower case and
// the separator a space (RFC 3339 §5.6).
func parseExpires(v string) (time.Time, bool) {
	v = strings.ToUpper(v)
	if len(v) > 10 && v[10] == ' ' {
		v = v[:10] + "T" + v[11:]
	}
	t, err := time.Parse(time.RFC3339, v)
	return t, err == nil
}

type securityTxtState int

const (
	securityTxtUnknown securityTxtState = iota // the answer says nothing about the file
	securityTxtAbsent
	securityTxtPresent
)

// read asks for path and decides whether a security.txt is there.
func (SecurityTxt) read(ctx context.Context, f *fetcher, path string) (securityTxtState, securityTxt, *probe.Response, error) {
	r, err := f.get(ctx, path)
	switch {
	case err != nil || r == nil || r.RedirectRefused:
		return securityTxtUnknown, securityTxt{}, r, err
	case r.StatusCode == 404 || r.StatusCode == 410:
		return securityTxtAbsent, securityTxt{}, r, nil
	case r.StatusCode != 200:
		return securityTxtUnknown, securityTxt{}, r, nil
	}
	s, ok := parseSecurityTxt(r.Body)
	if !ok || looksLikeHTML(r.Body) {
		return securityTxtAbsent, securityTxt{}, r, nil
	}
	base, err := f.baseline(ctx) // a catch-all text page that happens to contain "Contact: ..."
	if err != nil {
		return securityTxtUnknown, securityTxt{}, r, err
	}
	if sameAsBaseline(r, base) {
		return securityTxtAbsent, securityTxt{}, r, nil
	}
	return securityTxtPresent, s, r, nil
}

// Run implements Check.
func (c SecurityTxt) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	f := newFetcher(t)
	var out []evidence.Finding
	add := func(key, path, payload string) {
		params := map[string]string{"path": path}
		if key == "security_txt_missing" || key == "security_txt_legacy_location" {
			params = map[string]string{}
		}
		out = append(out, evidence.New(c.ID(), key, params, evidence.KindHttpResponse, t.URL(path), payload))
	}

	path := securityTxtPath
	state, file, resp, err := c.read(ctx, f, path)
	if err != nil {
		return nil, err
	}
	if state == securityTxtAbsent {
		first := resp.StatusCode
		path = securityTxtLegacyPath
		if state, file, resp, err = c.read(ctx, f, path); err != nil {
			return nil, err
		}
		switch state {
		case securityTxtAbsent:
			add("security_txt_missing", securityTxtPath,
				fmt.Sprintf("GET %s -> HTTP %d and GET %s -> HTTP %d: neither answer is a security.txt (no field of RFC 9116)",
					securityTxtPath, first, securityTxtLegacyPath, resp.StatusCode))
		case securityTxtPresent:
			add("security_txt_legacy_location", path,
				fmt.Sprintf("GET %s -> HTTP %d without the file; GET %s -> HTTP %d with it. RFC 9116 requires %s",
					securityTxtPath, first, path, resp.StatusCode, securityTxtPath))
		}
	}
	if state != securityTxtPresent {
		return out, f.done()
	}

	if len(file.contacts) == 0 {
		add("security_txt_contact_missing", path,
			fmt.Sprintf("GET %s -> HTTP %d, a security.txt without a Contact field (RFC 9116 requires at least one)", path, resp.StatusCode))
	}
	switch len(file.expires) {
	case 0:
		add("security_txt_expires_invalid", path,
			fmt.Sprintf("GET %s -> HTTP %d, a security.txt without an Expires field (RFC 9116 requires exactly one)", path, resp.StatusCode))
	case 1:
		v := evidence.Truncate(file.expires[0], 80)
		if when, ok := parseExpires(file.expires[0]); !ok {
			add("security_txt_expires_invalid", path,
				fmt.Sprintf("GET %s -> HTTP %d, Expires: %q is not an RFC 3339 date and time (such as 2030-01-31T12:00:00Z)", path, resp.StatusCode, v))
		} else if when.Before(now()) {
			add("security_txt_expired", path,
				fmt.Sprintf("GET %s -> HTTP %d, Expires: %s has passed", path, resp.StatusCode, v))
		}
	default:
		add("security_txt_expires_invalid", path,
			fmt.Sprintf("GET %s -> HTTP %d, a security.txt with %d Expires fields (RFC 9116 allows exactly one)", path, resp.StatusCode, len(file.expires)))
	}
	return out, f.done()
}
