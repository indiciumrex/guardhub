package rdap

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestServers(t *testing.T) {
	if len(servers) < 1000 {
		t.Fatalf("only %d endings", len(servers))
	}
	for tld, base := range servers {
		if !strings.HasPrefix(base, "https://") || !strings.HasSuffix(base, "/") {
			t.Errorf("%s: %s", tld, base)
		}
	}
	c := New("", "", http.DefaultTransport, time.Second)
	if got := c.server("example.com"); got != "https://rdap.verisign.com/com/v1/" {
		t.Errorf("com: %q", got)
	}
	if _, err := c.Domain(context.Background(), "example.invalid"); !errors.Is(err, ErrNoServer) {
		t.Errorf("unlisted ending: %v", err)
	}
}

func TestRegistrable(t *testing.T) {
	c := New("", "", http.DefaultTransport, time.Second)
	for host, want := range map[string]string{
		"example.com": "example.com", "www.Example.com.": "example.com", "a.b.example.co.uk": "example.co.uk",
		"shop.example.com.tr": "example.com.tr", "github.io": "", "someone.github.io": "", "co.uk": "", "com": "",
		"localhost": "", "192.0.2.1": "", "2001:db8::1": "", "[2001:db8::1]": "",
	} {
		got, ok := c.Registrable(host)
		if ok != (want != "") || (ok && got != want) {
			t.Errorf("%s: %q %v, want %q", host, got, ok, want)
		}
	}
	lab := New("http://rdap.lab.test", "lab.test", http.DefaultTransport, time.Second)
	for host, want := range map[string]string{"a.lab.test": "a.lab.test", "www.a.lab.test": "a.lab.test", "cdn.example.com": "example.com"} {
		if got, _ := lab.Registrable(host); got != want {
			t.Errorf("lab %s: %q", host, got)
		}
	}
}

func TestDomain(t *testing.T) {
	const rdapType = "application/rdap+json; charset=utf-8"
	const full = `{"objectClassName":"domain","ldhName":"EXAMPLE.TEST","status":["client transfer prohibited","autoRenewPeriod"],
		"events":[{"eventAction":"registrar expiration","eventDate":"2020-01-01T00:00:00Z"},{"eventAction":"expiration","eventDate":"2030-01-02T03:04:05.6Z"}],
		"rdapConformance":["rdap_level_0","icann_rdap_response_profile_1"]}`
	cases := map[string]struct {
		code        int
		ctype, body string
		want        error
	}{
		"registered":        {200, rdapType, full, nil},
		"not registered":    {404, rdapType, "", ErrNotRegistered},
		"web server's 404":  {404, "text/html", "<h1>Not found</h1>", ErrUnavailable},
		"rate limited":      {429, rdapType, `{"errorCode":429}`, ErrUnavailable},
		"elsewhere":         {302, rdapType, "", ErrUnavailable},
		"another domain":    {200, rdapType, strings.Replace(full, "EXAMPLE", "OTHER", 1), ErrUnavailable},
		"a nameserver":      {200, rdapType, strings.Replace(full, `"domain"`, `"nameserver"`, 1), ErrUnavailable},
		"cut off":           {200, rdapType, full[:60], ErrUnavailable},
		"a page with a 200": {200, "text/html", full, ErrUnavailable},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var seen []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen = append(seen, r.Method+" "+r.URL.Path)
				w.Header().Set("Content-Type", tc.ctype)
				w.Header().Set("Location", "/elsewhere")
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			d, err := New(srv.URL, "", http.DefaultTransport, time.Second).Domain(context.Background(), "example.test")
			if !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
			if len(seen) != 1 || seen[0] != "GET /domain/example.test" {
				t.Errorf("requests %q", seen)
			}
			if err == nil && (!d.Status["clienttransferprohibited"] || !d.Status["autorenewperiod"] || !d.ICANNProfile ||
				!d.Expires.Equal(time.Date(2030, 1, 2, 3, 4, 5, 6e8, time.UTC))) {
				t.Errorf("%+v", d)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New("http://127.0.0.1:1", "", http.DefaultTransport, time.Second).Domain(ctx, "example.test"); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}
