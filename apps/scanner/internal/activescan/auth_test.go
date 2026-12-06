package activescan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
)

const (
	authUser   = "gh7user@auth.lab.test"
	authPass   = "auth-lab-pass"
	homeMarker = "gh7-home-secret-QZ9"
)

// authLab is a configurable in-process auth site. mode picks the behaviour:
//
//	"vuln"    no session rotation on login; login and reset enumerate usernames
//	"rotate"  rotates the session on login; generic messages
//	"generic" no rotation BUT one generic message for every username (no enum)
//	"nonce"   rotates; generic message carrying a per-request nonce
func authLab(t *testing.T, mode string) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	sess := map[string]string{} // sid -> user ("" anonymous)
	n := 0
	newSid := func(user string) string {
		mu.Lock()
		defer mu.Unlock()
		n++
		sid := fmt.Sprintf("sid%d%s", n, strings.Repeat("a", 12))
		sess[sid] = user
		return sid
	}
	sidOf := func(r *http.Request) (string, string, bool) {
		for _, c := range r.Cookies() {
			if c.Name == "sid" {
				mu.Lock()
				u, ok := sess[c.Value]
				mu.Unlock()
				return c.Value, u, ok
			}
		}
		return "", "", false
	}
	forms := `<form id=login method=post action="/login"><input name=user type=email>` +
		`<input name=password type=password><button type=submit>Sign in</button></form>` +
		`<form id=forgot method=post action="/forgot"><input name=user type=email>` +
		`<button type=submit>Send reset link</button></form>`
	html := func(w http.ResponseWriter, status int, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write([]byte("<html><body>" + body + "</body></html>"))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := sidOf(r); !ok {
			sid := newSid("")
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true})
		}
		extra := ""
		if mode == "nonce" {
			mu.Lock()
			n++
			extra = fmt.Sprintf("<!-- req %d%s -->", n, strings.Repeat("b", 20))
			mu.Unlock()
		}
		html(w, 200, forms+extra)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			html(w, 405, "no")
			return
		}
		_ = r.ParseForm()
		u, p := r.PostFormValue("user"), r.PostFormValue("password")
		sid, _, _ := sidOf(r)
		if u == authUser && p == authPass {
			switch mode {
			case "rotate", "nonce":
				fresh := newSid(u)
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: fresh, Path: "/", HttpOnly: true})
			default: // vuln, generic: promote the existing (pre-login) sid, no rotation
				mu.Lock()
				sess[sid] = u
				mu.Unlock()
			}
			w.Header().Set("Location", "/home")
			w.WriteHeader(302)
			return
		}
		switch mode {
		case "generic", "rotate":
			html(w, 401, "<p>Invalid username or password.</p>"+forms)
		case "nonce":
			mu.Lock()
			n++
			nonce := fmt.Sprintf("%d%s", n, strings.Repeat("c", 20))
			mu.Unlock()
			html(w, 401, "<p>Invalid username or password.</p><!-- "+nonce+" -->"+forms)
		default: // vuln: different answers for a real vs an unknown username (no echo)
			if u == authUser {
				html(w, 401, "<p>Wrong password for that account.</p>"+forms)
			} else {
				html(w, 404, "<p>No account is registered with that address.</p>"+forms)
			}
		}
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		if _, u, ok := sidOf(r); ok && u != "" {
			html(w, 200, "<p>"+homeMarker+" Signed in as "+u+".</p>")
			return
		}
		w.Header().Set("Location", "/")
		w.WriteHeader(302)
	})
	mux.HandleFunc("/forgot", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			html(w, 405, "no")
			return
		}
		_ = r.ParseForm()
		u := r.PostFormValue("user")
		if mode == "vuln" {
			if u == authUser {
				html(w, 200, "<p>A reset link has been sent to your email.</p>")
			} else {
				html(w, 404, "<p>No account is registered with that address.</p>")
			}
			return
		}
		html(w, 200, "<p>If an account exists for that address, a reset link is on its way.</p>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func authEnv(t *testing.T, srv *httptest.Server, withCreds bool) Env {
	t.Helper()
	origin, _ := url.Parse(srv.URL)
	scope, err := active.NewScope(srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := active.NewClient(active.Options{Scope: scope, Kill: &active.StaticKill{}, Log: &active.RequestLog{},
		Timeout: 3 * time.Second, AllowPrivateHosts: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	// fetch the index so the auth check has a page carrying the forms
	idx := origin.ResolveReference(&url.URL{Path: "/"})
	resp, err := cl.Send(context.Background(), active.Baseline(evidenceAuthID(), idx))
	if err != nil {
		t.Fatal(err)
	}
	env := Env{Client: cl, Origin: origin, Pages: []Page{{URL: idx, Resp: resp}}}
	if withCreds {
		env.CredsA = active.Credentials{Username: authUser, Password: authPass}
		env.SessionA = &active.Session{Name: "A", Cookie: "sid=probe", Marker: homeMarker}
	}
	return env
}

func evidenceAuthID() string { return Auth{}.ID() }

func authKeys(t *testing.T, env Env) map[string]bool {
	t.Helper()
	fs, err := Auth{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]bool{}
	for _, f := range fs {
		m[f.FindingKey] = true
	}
	return m
}

func TestAuthVulnerableSite(t *testing.T) {
	got := authKeys(t, authEnv(t, authLab(t, "vuln"), true))
	for _, k := range []string{"session_fixation", "username_enumeration", "reset_enumeration"} {
		if !got[k] {
			t.Errorf("expected %s on the vulnerable site; got %v", k, got)
		}
	}
}

func TestAuthRotatingSessionIsNotFixation(t *testing.T) {
	got := authKeys(t, authEnv(t, authLab(t, "rotate"), true))
	if got["session_fixation"] {
		t.Error("session_fixation reported on a site that rotates the session on login")
	}
	if got["username_enumeration"] {
		t.Error("username_enumeration reported on a site with a generic message")
	}
}

func TestAuthGenericMessageIsNotEnumeration(t *testing.T) {
	got := authKeys(t, authEnv(t, authLab(t, "generic"), true))
	if got["username_enumeration"] || got["reset_enumeration"] {
		t.Errorf("enumeration reported on a site with one generic message: %v", got)
	}
}

func TestAuthPerRequestNonceIsNotEnumeration(t *testing.T) {
	got := authKeys(t, authEnv(t, authLab(t, "nonce"), true))
	if got["username_enumeration"] {
		t.Error("username_enumeration reported on a site whose body carries a per-request nonce")
	}
	if got["session_fixation"] {
		t.Error("session_fixation reported on a rotating site")
	}
}

func TestAuthNoCredentialsNoRun(t *testing.T) {
	fs, err := Auth{}.Run(context.Background(), authEnv(t, authLab(t, "vuln"), false))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Errorf("auth check ran without a consented account: %v", fs)
	}
}

// TestAuthPostBodyNotLogged: credential values never reach the request log.
func TestAuthPostBodyNotLogged(t *testing.T) {
	srv := authLab(t, "vuln")
	origin, _ := url.Parse(srv.URL)
	scope, _ := active.NewScope(srv.URL, nil)
	log := &active.RequestLog{}
	cl, _ := active.NewClient(active.Options{Scope: scope, Kill: &active.StaticKill{}, Log: log,
		Timeout: 3 * time.Second, AllowPrivateHosts: []string{"127.0.0.1"}})
	idx := origin.ResolveReference(&url.URL{Path: "/"})
	resp, _ := cl.Send(context.Background(), active.Baseline(evidenceAuthID(), idx))
	env := Env{Client: cl, Origin: origin, Pages: []Page{{URL: idx, Resp: resp}},
		CredsA:   active.Credentials{Username: authUser, Password: authPass},
		SessionA: &active.Session{Name: "A", Cookie: "sid=probe", Marker: homeMarker}}
	_, _ = Auth{}.Run(context.Background(), env)
	for _, e := range log.Entries() {
		for _, secret := range []string{authPass, authUser} {
			if strings.Contains(e.Param, secret) || strings.Contains(e.PayloadID, secret) || strings.Contains(e.PayloadHash, secret) {
				t.Errorf("a credential value appeared in the request log: %+v", e)
			}
		}
	}
}
