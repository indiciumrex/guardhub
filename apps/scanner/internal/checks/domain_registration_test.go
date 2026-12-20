package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
	"github.com/hksolutions/guardhub/apps/scanner/internal/rdap"
)

// registry answers every domain query with body (and its own name in it).
func registry(t *testing.T, code int, body string) (*rdap.Client, *[]string) {
	t.Helper()
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		w.Header().Set("Content-Type", "application/rdap+json")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(strings.ReplaceAll(body, "%s", r.URL.Path[len("/domain/"):])))
	}))
	t.Cleanup(srv.Close)
	return rdap.New(srv.URL, "", http.DefaultTransport, time.Second), &asked
}

func rdapBody(expires, status, conformance string) string {
	ev := ""
	if expires != "" {
		ev = `{"eventAction":"expiration","eventDate":"` + expires + `"}`
	}
	return `{"objectClassName":"domain","ldhName":"%s","status":[` + status + `],"events":[` + ev + `],"rdapConformance":["rdap_level_0"` + conformance + `]}`
}

// runRegistration runs c and returns how many requests went through the probe
// client, the only way to the site.
func runRegistration(t *testing.T, c DomainRegistration, host string) ([]evidence.Finding, int, error) {
	t.Helper()
	client := probe.New(probe.Options{})
	t.Cleanup(client.Close)
	target, err := NewTarget("https://"+host, client)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := c.Run(context.Background(), target)
	validateFindings(t, fs)
	return fs, client.RequestsUsed(), err
}

func TestDomainRegistration(t *testing.T) {
	const (
		icann  = `,"icann_rdap_response_profile_1"`
		locked = `"client transfer prohibited"`
		open   = `"active"`
		far    = "2027-09-01T12:00:00Z"
	)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name, host string
		code       int
		body       string
		want       []string
	}{
		{"fine", "example.com", 200, rdapBody(far, locked, icann), nil},
		{"expired", "example.com", 200, rdapBody("2026-12-18T12:00:00Z", open, icann), []string{"domain_expired"}},
		{"renewal running today", "example.com", 200, rdapBody("2026-12-20T02:00:00Z", locked, icann), []string{"domain_expiring_soon"}},
		{"two weeks", "www.example.com", 200, rdapBody("2027-01-03T12:00:00Z", locked, icann), []string{"domain_expiring_soon"}},
		{"just over two weeks", "example.com", 200, rdapBody("2027-01-03T12:00:01Z", locked, icann), nil},
		{"unlocked", "example.com", 200, rdapBody(far, open, icann), []string{"domain_transfer_lock_missing"}},
		{"locked by the registry", "example.com", 200, rdapBody(far, `"serverTransferProhibited"`, icann), nil},
		{"soon and unlocked", "example.com", 200, rdapBody("2026-12-25T12:00:00Z", open, icann), []string{"domain_expiring_soon", "domain_transfer_lock_missing"}},
		{"country ending", "example.fr", 200, rdapBody(far, open, icann), nil},
		{"encoded ending", "example.xn--p1ai", 200, rdapBody(far, open, icann), nil},
		{"no profile", "example.com", 200, rdapBody(far, open, ""), nil},
		{"no status at all", "example.com", 200, rdapBody(far, "", icann), nil},
		{"no date", "example.com", 200, rdapBody("", locked, icann), nil},
		{"not registered", "example.com", 404, "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg, asked := registry(t, tc.code, tc.body)
			fs, used, err := runRegistration(t, DomainRegistration{RDAP: reg, now: func() time.Time { return now }}, tc.host)
			if err != nil {
				t.Fatal(err)
			}
			requireKeys(t, fs, tc.want...)
			if len(*asked) != 1 || used != 0 {
				t.Errorf("registry asked %q, %d requests to the site", *asked, used)
			}
			for _, f := range fs {
				if f.FindingKey == "domain_expiring_soon" && tc.name == "renewal running today" && f.Params["days_left"] != "0" {
					t.Errorf("days_left %q", f.Params["days_left"])
				}
			}
		})
	}
}

func TestDomainRegistrationWithoutAnAnswer(t *testing.T) {
	// a registry that is down is an error (the check could not look), not "fine"
	reg, _ := registry(t, 503, "{}")
	if _, _, err := runRegistration(t, DomainRegistration{RDAP: reg}, "example.com"); err == nil {
		t.Error("no error for a registry that is down")
	}
	// names nobody registered with a registry are never asked about
	for _, host := range []string{"someone.github.io", "192.0.2.1"} {
		reg, asked := registry(t, 200, "{}")
		if fs, _, err := runRegistration(t, DomainRegistration{RDAP: reg}, host); err != nil || len(fs) != 0 || len(*asked) != 0 {
			t.Errorf("%s: %v %v %q", host, fs, err, *asked)
		}
	}
}
