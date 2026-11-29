package active

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active/oobserver"
)

func TestCollaboratorRoundTrip(t *testing.T) {
	collab := httptest.NewServer(oobserver.New(100))
	defer collab.Close()
	c := HTTPCollaborator{Base: collab.URL, HTTP: collab.Client()}
	tok, other := NewToken(), NewToken()
	if len(tok) != 32 || tok == other {
		t.Fatalf("tokens %q %q", tok, other)
	}
	ctx := context.Background()
	if seen, err := c.Seen(ctx, tok); err != nil || seen {
		t.Fatalf("seen before any hit: %v %v", seen, err)
	}
	// a vulnerable "target" fetches whatever URL it is given
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u := r.URL.Query().Get("url"); u != "" {
			if resp, err := http.Get(u); err == nil {
				_ = resp.Body.Close()
			}
		}
	}))
	defer target.Close()
	cl, log := newTestClient(t, target, &StaticKill{}, Limits{})
	p, _ := PayloadByID("ssrf.oob.http")
	if _, err := cl.Send(ctx, OOBProbe("active_ssrf", mustURL(t, target.URL+"/fetch"), "url", p, c.URL(tok))); err != nil {
		t.Fatal(err)
	}
	seen, err := WaitSeen(ctx, c, tok, 2*time.Second, 50*time.Millisecond)
	if err != nil || !seen {
		t.Fatalf("hit not seen: %v %v", seen, err)
	}
	if seen, _ := c.Seen(ctx, other); seen {
		t.Fatal("another token reported as seen")
	}
	e := log.Entries()[0]
	if e.PayloadID != "ssrf.oob.http" || e.PayloadHash == "" {
		t.Fatalf("log %+v", e)
	}
}

func TestDomainCollaboratorRoundTrip(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	l := &oobserver.Listener{Domain: "oob.example.net", Secret: []byte(secret)}
	probes := httptest.NewServer(l.Probe())
	defer probes.Close()
	api := httptest.NewServer(l.API())
	defer api.Close()
	base := DomainCollaborator{Domain: "oob.example.net", API: api.URL, Secret: secret, HTTP: api.Client()}
	c := base.ForScan("3F2504E0-4F89-11D3-9A0C-0305E82C3301").(DomainCollaborator)
	tok := NewToken()
	u := c.URL(tok)
	if u != "http://3f2504e04f8911d39a0c0305e82c3301-"+tok[:24]+".oob.example.net/" || len(c.Label(tok)) > 63 {
		t.Fatalf("url %q", u)
	}
	ctx := context.Background()
	if seen, err := c.Seen(ctx, tok); err != nil || seen {
		t.Fatalf("seen before any hit: %v %v", seen, err)
	}
	// a vulnerable "target" fetches the URL it is given (DNS for the test domain is the probe server)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pu, err := url.Parse(r.URL.Query().Get("url"))
		if err != nil {
			return
		}
		req, _ := http.NewRequest(http.MethodGet, probes.URL+pu.Path, nil)
		req.Host = pu.Host
		if resp, err := http.DefaultClient.Do(req); err == nil {
			if resp.StatusCode != http.StatusNoContent {
				t.Errorf("collaborator answered %d", resp.StatusCode)
			}
			_ = resp.Body.Close()
		}
	}))
	defer target.Close()
	cl, _ := newTestClient(t, target, &StaticKill{}, Limits{})
	p, _ := PayloadByID("ssrf.oob.http")
	if _, err := cl.Send(ctx, OOBProbe("active_ssrf", mustURL(t, target.URL+"/fetch"), "url", p, u)); err != nil {
		t.Fatal(err)
	}
	if seen, err := WaitSeen(ctx, c, tok, 2*time.Second, 50*time.Millisecond); err != nil || !seen {
		t.Fatalf("hit not seen: %v %v", seen, err)
	}
	// another scan's id for the same token is a different interaction
	if seen, _ := base.ForScan("another-scan").Seen(ctx, tok); seen {
		t.Fatal("another scan's id reported as seen")
	}
	// without the right secret the scanner learns nothing (an error, never a false "seen")
	wrong := c
	wrong.Secret = "not-the-secret-not-the-secret-xx"
	if seen, err := wrong.Seen(ctx, tok); err == nil || seen {
		t.Fatalf("wrong secret: %v %v", seen, err)
	}
}
