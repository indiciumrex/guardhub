package activescan

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
)

// redirectLab: body redirects (meta refresh, script location) and unlinked
// return-to parameters, each next to look-alikes that must not be reported.
func redirectLab(t *testing.T, asked *sync.Map) *httptest.Server {
	t.Helper()
	js := func(v string) string { b, _ := json.Marshal(v); return strings.ReplaceAll(string(b), "/", `\/`) }
	pg := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><html><head>" + body + "</head><body>ok</body></html>"))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.URL.RequestURI(), true)
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		pg(w, `<a href="/meta?to=/home">a</a><a href="/js?u=/home">b</a><a href="/jsr?dest=/home">c</a>`+
			`<a href="/meta-safe?to=/home">d</a><a href="/js-display?q=hi">e</a><a href="/cfg?u=/home">f</a>`+
			`<a href="/comment?u=/home">g</a><a href="/extscript?u=/home">h</a><a href="/eq?u=/home">i</a>`+
			`<a href="/login">j</a><a href="/signin">k</a><a href="/about">l</a>`)
	})
	h := func(p string, f func(r *http.Request) string) {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			asked.Store(r.URL.RequestURI(), true)
			pg(w, f(r))
		})
	}
	q := func(r *http.Request, k string) string { return r.URL.Query().Get(k) }
	// VULN: the value is the meta refresh target (HTML-escaped, which the browser undoes)
	h("/meta", func(r *http.Request) string {
		return `<meta http-equiv="refresh" content="0; url=` + html.EscapeString(q(r, "to")) + `">`
	})
	// VULN: the value, JSON-encoded, is assigned to window.location.href
	h("/js", func(r *http.Request) string { return `<script>window.location.href = ` + js(q(r, "u")) + `;</script>` })
	// VULN: location.replace with a single-quoted literal
	h("/jsr", func(r *http.Request) string {
		return `<script>location.replace('` + strings.ReplaceAll(q(r, "dest"), "'", `\'`) + `')</script>`
	})
	// SAFE: only a same-site path is used
	h("/meta-safe", func(r *http.Request) string {
		to := q(r, "to")
		if !strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//") {
			to = "/"
		}
		return `<meta http-equiv="refresh" content="0; url=` + html.EscapeString(to) + `">`
	})
	// SAFE: reflected in a script, but only displayed
	h("/js-display", func(r *http.Request) string {
		return `<script>var shown = ` + js(q(r, "q")) + `; document.title = shown;</script>`
	})
	// SAFE: another object's location field
	h("/cfg", func(r *http.Request) string {
		return `<script>var cfg = {}; cfg.location = ` + js(q(r, "u")) + `;</script>`
	})
	// SAFE: inside an HTML comment
	h("/comment", func(r *http.Request) string {
		return `<!-- <meta http-equiv="refresh" content="0; url=` + html.EscapeString(q(r, "u")) + `"> -->`
	})
	// SAFE: an external script's inline text never runs
	h("/extscript", func(r *http.Request) string {
		return `<script src="/a.js">location.href = ` + js(q(r, "u")) + `</script>`
	})
	// SAFE: a comparison, not an assignment
	h("/eq", func(r *http.Request) string {
		return `<script>if (location.href === ` + js(q(r, "u")) + `) {}</script>`
	})
	// VULN (unlinked parameter): /login sends the browser to returnUrl
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.URL.RequestURI(), true)
		if u := q(r, "returnUrl"); u != "" {
			http.Redirect(w, r, u, http.StatusFound)
			return
		}
		pg(w, "<title>Sign in</title>")
	})
	// SAFE (unlinked parameter): /signin honours only a same-site next
	mux.HandleFunc("/signin", func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.URL.RequestURI(), true)
		if u := q(r, "next"); strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//") {
			http.Redirect(w, r, u, http.StatusFound)
			return
		}
		pg(w, "<title>Sign in</title>")
	})
	// /about is not a hand-off page: its next is never guessed
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.URL.RequestURI(), true)
		if u := q(r, "next"); u != "" {
			http.Redirect(w, r, u, http.StatusFound)
			return
		}
		pg(w, "<title>About</title>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestRedirectDeep(t *testing.T) {
	var asked sync.Map
	env := newEnv(t, redirectLab(t, &asked))
	fs, err := Redirect{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fs {
		got = append(got, f.Params["path"]+"?"+f.Params["param"])
	}
	sort.Strings(got)
	want := []string{"/js?u", "/jsr?dest", "/login?returnUrl", "/meta?to"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("reported %v, want %v", got, want)
	}
	// /about's unlinked next is never tried; /login stops at the first name that works
	asked.Range(func(k, _ any) bool {
		u := k.(string)
		if strings.HasPrefix(u, "/about?") {
			t.Errorf("guessed a parameter on a page that is not a hand-off page: %s", u)
		}
		if strings.HasPrefix(u, "/login?") && (strings.Contains(u, "return_to=") || strings.Contains(u, "continue=") || strings.Contains(u, "dest=")) {
			t.Errorf("kept guessing on /login after returnUrl worked: %s", u)
		}
		return true
	})
}

func TestMemberAccess(t *testing.T) {
	for in, want := range map[string]bool{"cfg.": true, "cfg . ": true, "x = 1; ": false, "": false, "(": false} {
		if memberAccess([]byte(in)) != want {
			t.Errorf("memberAccess(%q) != %v", in, want)
		}
	}
}

func TestJSUnescape(t *testing.T) {
	for in, want := range map[string]string{
		`https:\/\/gh-canary.invalid\/`:       "https://gh-canary.invalid/",
		`https:\x2f\x2fgh-canary.invalid`:     "https://gh-canary.invalid",
		`https:\u002f\u002fgh-canary.invalid`: "https://gh-canary.invalid",
		`plain`:                               "plain",
		`it\'s`:                               "it's",
	} {
		if got := jsUnescape(in); got != want {
			t.Errorf("jsUnescape(%q) = %q, want %q", in, got, want)
		}
	}
}

// A hand-off page already reported through the parameter it links gets no
// guessed names: the page is reported, and the guesses would only spend budget.
func TestRedirectNoGuessOnReportedPage(t *testing.T) {
	var asked sync.Map
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<a href="/go?to=/home">go</a>`))
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.URL.RequestURI(), true)
		// its own link (to=/home) shows a page; any absolute URL is followed
		if u := r.URL.Query().Get("to"); strings.HasPrefix(u, "https://") {
			http.Redirect(w, r, u, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	fs, err := Redirect{}.Run(context.Background(), newEnv(t, srv))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Params["param"] != "to" {
		t.Fatalf("findings %v", fs)
	}
	asked.Range(func(k, _ any) bool {
		u := k.(string)
		for _, name := range redirectParams {
			if strings.Contains(u, "?"+name+"=") || strings.Contains(u, "&"+name+"=") {
				t.Errorf("guessed %s on a reported page: %s", name, u)
			}
		}
		return true
	})
}
