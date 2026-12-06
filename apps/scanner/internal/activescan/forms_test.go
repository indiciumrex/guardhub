package activescan

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
)

// formsLab is an in-process site with a login form and a reset form. mode:
//
//	"vuln"   login echoes the username unencoded; reset concatenates it into SQL (error shown)
//	"attr"   login re-fills the form with the username, escaping < > but not "
//	"safe"   login echoes the username encoded; reset is parameterized
//	"waf"    reset refuses any quote with 403 and no database error
//	"always" reset shows the same database error for every username
//	"signup" the only form is a registration form (user + password)
type formsLab struct {
	srv *httptest.Server

	mu      sync.Mutex
	posts   map[string]int // path -> POSTs received
	cookies int            // POSTs that carried a cookie
}

func newFormsLab(t *testing.T, mode string) *formsLab {
	t.Helper()
	l := &formsLab{posts: map[string]int{}}
	forms := `<form id=login method=post action="/login"><input type=hidden name=csrf value=tok>` +
		`<input name=user type=email><input name=password type=password><button type=submit>Sign in</button></form>` +
		`<form id=forgot method=post action="/forgot"><input name=user type=email>` +
		`<button type=submit>Send reset link</button></form>`
	if mode == "signup" {
		forms = `<form id=signup method=post action="/register"><input name=user type=email>` +
			`<input name=password type=password><button type=submit>Create account</button></form>`
	}
	write := func(w http.ResponseWriter, status int, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write([]byte("<html><body>" + body + "</body></html>"))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			l.count(r)
			write(w, 200, "<p>Thanks.</p>")
			return
		}
		write(w, 200, forms)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		l.count(r)
		_ = r.ParseForm()
		u := r.PostFormValue("user")
		switch mode {
		case "vuln":
			write(w, 401, "<p>No account named "+u+".</p>") // VULN: unencoded
		case "attr":
			v := strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(u)
			write(w, 401, `<p>Invalid username or password.</p><input name=user value="`+v+`">`) // VULN: " not encoded
		default:
			write(w, 401, "<p>No account named "+html.EscapeString(u)+".</p>")
		}
	})
	mux.HandleFunc("/forgot", func(w http.ResponseWriter, r *http.Request) {
		l.count(r)
		_ = r.ParseForm()
		u := r.PostFormValue("user")
		switch mode {
		case "vuln":
			if strings.Count(u, "'")%2 == 1 { // VULN: an unbalanced quote breaks the concatenated SQL
				write(w, 200, `<p>Database error: sqlite3.OperationalError: unrecognized token: "'`+html.EscapeString(u)+`'"</p>`)
				return
			}
			write(w, 200, "<p>If an account exists, a reset link is on its way.</p>")
		case "waf":
			if strings.Contains(u, "'") {
				write(w, 403, "<p>Request blocked.</p>")
				return
			}
			write(w, 200, "<p>If an account exists, a reset link is on its way.</p>")
		case "always":
			write(w, 200, `<p>Database error: SQLITE_ERROR: no such table: users</p>`)
		default:
			write(w, 200, "<p>If an account exists, a reset link is on its way.</p>")
		}
	})
	l.srv = httptest.NewServer(mux)
	t.Cleanup(l.srv.Close)
	return l
}

func (l *formsLab) count(r *http.Request) {
	if r.Method != http.MethodPost {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.posts[r.URL.Path]++
	if r.Header.Get("Cookie") != "" {
		l.cookies++
	}
}

func formsEnv(t *testing.T, l *formsLab) (Env, *active.RequestLog) {
	t.Helper()
	origin, _ := url.Parse(l.srv.URL)
	scope, err := active.NewScope(l.srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	log := &active.RequestLog{}
	cl, err := active.NewClient(active.Options{Scope: scope, Kill: &active.StaticKill{}, Log: log,
		Timeout: 3 * time.Second, AllowPrivateHosts: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	idx := origin.ResolveReference(&url.URL{Path: "/"})
	resp, err := cl.Send(context.Background(), active.Baseline(Forms{}.ID(), idx))
	if err != nil {
		t.Fatal(err)
	}
	// a consented session A is present (as in a logged-in scan): the form check must not use it
	return Env{Client: cl, Origin: origin, Pages: []Page{{URL: idx, Resp: resp}},
		SessionA: &active.Session{Name: "A", Cookie: "sid=probe", Marker: homeMarker}}, log
}

func formsFindings(t *testing.T, env Env) map[string]string {
	t.Helper()
	fs, err := Forms{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, f := range fs {
		m[f.FindingKey] = f.Evidence.Location
	}
	return m
}

func TestFormsVulnerableSite(t *testing.T) {
	l := newFormsLab(t, "vuln")
	env, _ := formsEnv(t, l)
	got := formsFindings(t, env)
	if got["reflected_xss_post"] != l.srv.URL+"/login?user" {
		t.Errorf("reflected_xss_post at /login?user expected; got %v", got)
	}
	if got["sql_error_post"] != l.srv.URL+"/forgot?user" {
		t.Errorf("sql_error_post at /forgot?user expected; got %v", got)
	}
	if len(got) != 2 {
		t.Errorf("exactly two findings expected (login XSS, reset SQL); got %v", got)
	}
}

func TestFormsAttributeReflection(t *testing.T) {
	got := formsFindings(t, func() Env { e, _ := formsEnv(t, newFormsLab(t, "attr")); return e }())
	if got["reflected_xss_post"] == "" {
		t.Errorf("an unencoded \" in a re-filled value attribute must be found; got %v", got)
	}
}

func TestFormsSafeSiteNegatives(t *testing.T) {
	for _, mode := range []string{"safe", "waf", "always"} {
		env, _ := formsEnv(t, newFormsLab(t, mode))
		if got := formsFindings(t, env); len(got) != 0 {
			t.Errorf("%s: no finding expected (encoded echo / quote blocked without a DB error / error on every input); got %v", mode, got)
		}
	}
}

func TestFormsSkipsRegistration(t *testing.T) {
	l := newFormsLab(t, "signup")
	env, _ := formsEnv(t, l)
	_ = formsFindings(t, env)
	if n := l.posts["/register"]; n != 0 {
		t.Errorf("a registration form must never be submitted; got %d POSTs", n)
	}
}

// TestAuthSkipsRegistration: active_auth (which holds real credentials) never
// submits to a registration form either; the filter lives in the shared forms().
func TestAuthSkipsRegistration(t *testing.T) {
	l := newFormsLab(t, "signup")
	env, _ := formsEnv(t, l)
	env.CredsA = active.Credentials{Username: authUser, Password: authPass}
	if _, err := (Auth{}).Run(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if n := l.posts["/register"]; n != 0 {
		t.Errorf("active_auth must never submit a registration form; got %d POSTs", n)
	}
}

// TestFormsCapsAnonymousAndLog: per form at most 2 XSS + 3 SQL submits, none
// carries a cookie (never the consented session), and the log names fields only.
func TestFormsCapsAnonymousAndLog(t *testing.T) {
	for _, mode := range []string{"vuln", "safe", "attr"} {
		l := newFormsLab(t, mode)
		env, log := formsEnv(t, l)
		_ = formsFindings(t, env)
		for path, n := range l.posts {
			if n > 5 {
				t.Errorf("%s: %d POSTs to %s (max 2 XSS + 3 SQL)", mode, n, path)
			}
		}
		if l.cookies != 0 {
			t.Errorf("%s: %d form submits carried a cookie (must be anonymous)", mode, l.cookies)
		}
		perTech := map[string]int{}
		for _, e := range log.Entries() {
			if e.Method != http.MethodPost {
				continue
			}
			if !strings.HasPrefix(e.PayloadID, "forms.") {
				t.Errorf("%s: a POST logged with payload id %q", mode, e.PayloadID)
			}
			if strings.ContainsAny(e.Param, "<\"'@") {
				t.Errorf("%s: a value reached the log's param (field names only): %q", mode, e.Param)
			}
			perTech[e.Path+"|"+strings.Split(e.PayloadID, ".")[1]]++
		}
		for k, n := range perTech {
			if n > 3 {
				t.Errorf("%s: %d submits for %s (cap 3 per technique and action)", mode, n, k)
			}
		}
	}
}

// TestFormInjectCap: the client refuses a 4th submit of one technique to one action.
func TestFormInjectCap(t *testing.T) {
	l := newFormsLab(t, "safe")
	env, _ := formsEnv(t, l)
	action, _ := url.Parse(l.srv.URL + "/forgot")
	p, _ := active.PayloadByID("forms.sqli.base")
	wrong, _ := active.PayloadByID("forms.pass.wrong")
	for i := 0; i < 4; i++ {
		r, err := active.FormInject(Forms{}.ID(), "forms.sqli", action, nil, "user", "", p, wrong)
		if err != nil {
			t.Fatal(err)
		}
		_, err = env.Client.Send(context.Background(), r)
		if i < 3 && err != nil {
			t.Fatalf("submit %d refused: %v", i+1, err)
		}
		if i == 3 && err == nil {
			t.Fatal("a 4th forms.sqli submit to one action must be refused")
		}
	}
	if _, err := active.FormInject(Forms{}.ID(), "forms.other", action, nil, "user", "", p, wrong); err == nil {
		t.Error("an unknown technique must be refused")
	}
}
