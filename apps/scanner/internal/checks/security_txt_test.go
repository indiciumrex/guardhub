package checks

import (
	"net/http"
	"testing"
	"time"
)

const goodSecurityTxt = "# Expires: 2001-01-01T00:00:00Z\r\ncontact: mailto:security@example.test\r\nEXPIRES: 2099-12-31T23:59:59z\r\nPolicy: https://example.test/policy\r\n"

func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}

func TestSecurityTxt(t *testing.T) {
	contact, expires := "Contact: https://example.test/report\n", "Expires: 2099-12-31T23:59:59Z\n"
	signed := func(body string) string {
		return "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" + body +
			"-----BEGIN PGP SIGNATURE-----\n\nContact: not-a-field\nExpires: 2001-01-01T00:00:00Z\n-----END PGP SIGNATURE-----\n"
	}
	const wk, legacy = securityTxtPath, securityTxtLegacyPath
	for _, c := range []struct {
		name    string
		soft404 bool
		routes  map[string]http.HandlerFunc
		want    []string
	}{
		{"nothing there", false, nil, []string{"security_txt_missing"}},
		{"single-page app answers every path", true, nil, []string{"security_txt_missing"}},
		{"gone", false, map[string]http.HandlerFunc{wk: status(410)}, []string{"security_txt_missing"}},
		{"empty file", false, map[string]http.HandlerFunc{wk: text("")}, []string{"security_txt_missing"}},

		{"valid, any case, comment, CRLF", false, map[string]http.HandlerFunc{wk: text(goodSecurityTxt)}, nil},
		{"valid with BOM", false, map[string]http.HandlerFunc{wk: text("\xef\xbb\xbf" + contact + expires)}, nil},
		{"valid with offset and fraction", false, map[string]http.HandlerFunc{wk: text(contact + "Expires: 2099-01-01 10:00:00.5+03:00\n")}, nil},
		{"valid and signed", false, map[string]http.HandlerFunc{wk: text(signed("- " + contact + expires))}, nil},
		{"valid in both places", false, map[string]http.HandlerFunc{wk: text(contact + expires), legacy: text("Contact: x\n")}, nil},
		{"redirect to the legacy file", false, map[string]http.HandlerFunc{
			wk: http.RedirectHandler(legacy, http.StatusFound).ServeHTTP, legacy: text(contact + expires)}, nil},

		{"refused: unknown, not missing", false, map[string]http.HandlerFunc{wk: status(403)}, nil},
		{"server error: unknown", false, map[string]http.HandlerFunc{wk: status(500)}, nil},
		{"legacy refused: unknown", false, map[string]http.HandlerFunc{legacy: status(401)}, nil},
		{"redirect to another host: unknown", false, map[string]http.HandlerFunc{
			wk: http.RedirectHandler("https://other.example.test/security.txt", http.StatusFound).ServeHTTP}, nil},

		{"legacy only", false, map[string]http.HandlerFunc{legacy: text(contact + expires)}, []string{"security_txt_legacy_location"}},
		{"legacy only and expired", false, map[string]http.HandlerFunc{legacy: text(contact + "Expires: 2020-01-01T00:00:00Z\n")},
			[]string{"security_txt_legacy_location", "security_txt_expired"}},
		{"expired", false, map[string]http.HandlerFunc{wk: text(contact + "Expires: 2020-01-01T00:00:00Z\n")}, []string{"security_txt_expired"}},
		{"expired and signed", false, map[string]http.HandlerFunc{wk: text(signed(contact + "Expires: 2020-01-01T00:00:00Z\n"))}, []string{"security_txt_expired"}},
		{"no contact", false, map[string]http.HandlerFunc{wk: text(expires)}, []string{"security_txt_contact_missing"}},
		{"empty contact", false, map[string]http.HandlerFunc{wk: text("Contact:\n" + expires)}, []string{"security_txt_contact_missing"}},
		{"no expires", false, map[string]http.HandlerFunc{wk: text(contact)}, []string{"security_txt_expires_invalid"}},
		{"unreadable expires", false, map[string]http.HandlerFunc{wk: text(contact + "Expires: Thu, 31 Dec 2099 18:37:07 -0800\n")}, []string{"security_txt_expires_invalid"}},
		{"two expires", false, map[string]http.HandlerFunc{wk: text(contact + expires + expires)}, []string{"security_txt_expires_invalid"}},
		{"neither required field", false, map[string]http.HandlerFunc{wk: text("Policy: https://example.test/p\n")},
			[]string{"security_txt_contact_missing", "security_txt_expires_invalid"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			requireKeys(t, run(t, SecurityTxt{}, site(t, c.soft404, c.routes).URL), c.want...)
		})
	}
}

// A text catch-all that mentions a contact is the site's "not found" page.
func TestSecurityTxtTextCatchAll(t *testing.T) {
	requireKeys(t, run(t, SecurityTxt{}, newCatchAll(t, "Nothing here.\nContact: support@example.test\n")), "security_txt_missing")
}

// The expiry is compared with the moment of the scan, to the second.
func TestSecurityTxtExpiryMoment(t *testing.T) {
	when := time.Date(2030, 1, 31, 12, 0, 0, 0, time.UTC)
	srv := site(t, false, map[string]http.HandlerFunc{securityTxtPath: text("Contact: tel:+1\nExpires: 2030-01-31T15:00:00+03:00\n")})
	requireKeys(t, run(t, SecurityTxt{Now: func() time.Time { return when }}, srv.URL))
	requireKeys(t, run(t, SecurityTxt{Now: func() time.Time { return when.Add(time.Second) }}, srv.URL), "security_txt_expired")
}
