package active

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// The POST lane's caps hold in the client, whatever a module asks for: one
// real-account submit per technique in the whole scan (also across different
// form actions), at most 3 submits per technique and action, and no credential
// value in the request log.
func TestPostLaneCaps(t *testing.T) {
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	c, log := newTestClient(t, srv, &StaticKill{}, Limits{})
	ctx := context.Background()
	const mod = "active_auth"
	creds := Credentials{Username: "acct-a@example.test", Password: "s3cret-Value-42"}
	wrong, _ := PayloadByID("auth.pass.wrong")
	absent1, _ := PayloadByID("auth.user.absent1")
	absent2, _ := PayloadByID("auth.user.absent2")
	login, _ := url.Parse(srv.URL + "/login")
	login2, _ := url.Parse(srv.URL + "/signin")

	send := func(r Request, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Send(ctx, r)
		return err
	}
	if err := send(EnumReal(mod, login, nil, "user", "password", creds, wrong)); err != nil {
		t.Fatalf("first real enum submit refused: %v", err)
	}
	if err := send(EnumReal(mod, login2, nil, "user", "password", creds, wrong)); !errors.Is(err, ErrFormBudget) {
		t.Fatalf("a second real enum submit (another action) was not refused: %v", err)
	}
	for i, p := range []Payload{absent1, absent2} {
		if err := send(EnumProbe(mod, login, nil, "user", "password", p, wrong)); err != nil {
			t.Fatalf("probe %d refused: %v", i, err)
		}
	}
	if err := send(EnumProbe(mod, login, nil, "user", "password", absent1, wrong)); !errors.Is(err, ErrFormBudget) {
		t.Fatalf("a 4th submit to one action was not refused: %v", err)
	}
	if err := send(FixationLogin(mod, login, nil, "user", "password", creds, nil)); err != nil {
		t.Fatalf("the fixation login (own technique cap) was refused: %v", err)
	}
	if err := send(FixationLogin(mod, login2, nil, "user", "password", creds, nil)); !errors.Is(err, ErrFormBudget) {
		t.Fatalf("a second real login was not refused: %v", err)
	}
	if got := posts.Load(); got != 4 {
		t.Fatalf("POSTs that reached the server = %d, want 4", got)
	}
	for _, e := range log.Entries() {
		blob := e.Path + e.Param + e.PayloadID + e.PayloadHash
		if strings.Contains(blob, creds.Password) || strings.Contains(blob, creds.Username) {
			t.Fatalf("a credential value reached the request log: %+v", e)
		}
	}
}
