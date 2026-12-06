package activescan

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// depthLab: the B5 techniques. Each unencoded reflection place (comment,
// script string, textarea, title, unquoted attribute) next to an encoded
// look-alike; a double-quoted SQL string with the error shown and hidden; a
// redirect behind a filter that refuses only "//", next to a strict one.
// Test scaffolding, never shipped.
func depthLab(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, status int, body string) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		write(w, 200, `<html><body>`+
			`<a href="/cmt?c=a">1</a><a href="/js?v=a">2</a><a href="/ta?m=a">3</a><a href="/ttl?t=a">4</a><a href="/unq?w=a">5</a>`+
			`<a href="/cmt-safe?c=a">6</a><a href="/js-safe?v=a">7</a><a href="/unq-safe?w=a">8</a>`+
			`<a href="/dq?name=ada">9</a><a href="/dqb?name=ada">10</a><a href="/num?id=3">11</a>`+
			`<a href="/cont?to=/home">12</a><a href="/cont-safe?to=/home">13</a>`+
			`</body></html>`)
	})
	v := func(r *http.Request, k string) string { return r.URL.Query().Get(k) }
	mux.HandleFunc("/cmt", func(w http.ResponseWriter, r *http.Request) {
		write(w, 200, "<html><body><!-- draft: "+v(r, "c")+" --><p>ok</p></body></html>")
	})
	mux.HandleFunc("/js", func(w http.ResponseWriter, r *http.Request) {
		write(w, 200, `<html><body><script>var ref = '`+v(r, "v")+`';</script><p>ok</p></body></html>`)
	})
	mux.HandleFunc("/ta", func(w http.ResponseWriter, r *http.Request) {
		write(w, 200, "<html><body><textarea>"+v(r, "m")+"</textarea></body></html>")
	})
	mux.HandleFunc("/ttl", func(w http.ResponseWriter, r *http.Request) {
		write(w, 200, "<html><head><title>"+v(r, "t")+"</title></head><body>ok</body></html>")
	})
	mux.HandleFunc("/unq", func(w http.ResponseWriter, r *http.Request) {
		write(w, 200, "<html><body><input name=w value="+v(r, "w")+"></body></html>")
	})
	mux.HandleFunc("/cmt-safe", func(w http.ResponseWriter, r *http.Request) {
		write(w, 200, "<html><body><!-- draft: "+html.EscapeString(v(r, "c"))+" --><p>ok</p></body></html>")
	})
	mux.HandleFunc("/js-safe", func(w http.ResponseWriter, r *http.Request) {
		b, _ := json.Marshal(v(r, "v")) // Go escapes < > & in JSON strings
		write(w, 200, `<html><body><script>var ref = `+string(b)+`;</script><p>ok</p></body></html>`)
	})
	alnum := regexp.MustCompile(`[^A-Za-z0-9]`)
	mux.HandleFunc("/unq-safe", func(w http.ResponseWriter, r *http.Request) {
		write(w, 200, "<html><body><input name=w value="+alnum.ReplaceAllString(v(r, "w"), "")+"></body></html>")
	})
	// a string written between double quotes: an odd number of " breaks the statement
	dq := func(shown bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			n := v(r, "name")
			if strings.Count(n, `"`)%2 == 1 {
				if shown {
					write(w, 500, `<html><body>SQLITE_ERROR: unrecognized token: "\"`+html.EscapeString(n)+`\""</body></html>`)
				} else {
					write(w, 500, `<html><body>Something went wrong.</body></html>`)
				}
				return
			}
			if n == "ada" || n == `ada" AND "7"="7` {
				write(w, 200, `<html><body><p>ada: ada@example.test, member since 2019</p></body></html>`)
				return
			}
			write(w, 404, `<html><body><p>No such member.</p></body></html>`)
		}
	}
	mux.HandleFunc("/dq", dq(true))
	mux.HandleFunc("/dqb", dq(false))
	mux.HandleFunc("/num", func(w http.ResponseWriter, r *http.Request) {
		if id := v(r, "id"); id == `gh"` || strings.Contains(id, `" AND "`) {
			t.Errorf("a double-quote SQL probe was sent to a numeric parameter: %q", id)
		}
		write(w, 200, "<html><body>item</body></html>")
	})
	mux.HandleFunc("/cont", func(w http.ResponseWriter, r *http.Request) {
		to := v(r, "to")
		if strings.Contains(to, "//") {
			to = "/"
		}
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusFound)
	})
	own := regexp.MustCompile(`^/[a-z]*$`)
	mux.HandleFunc("/cont-safe", func(w http.ResponseWriter, r *http.Request) {
		to := v(r, "to")
		if !own.MatchString(to) {
			to = "/"
		}
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func findingsByPath(t *testing.T, c Check, env Env, only ...string) map[string]map[string]string {
	t.Helper()
	if len(only) > 0 { // one module's budget: only the routes this test is about
		var pts []Point
		for _, pt := range env.Points {
			for _, p := range only {
				if pt.URL.Path == p {
					pts = append(pts, pt)
				}
			}
		}
		env.Points = pts
	}
	fs, err := c.Run(context.Background(), env)
	if err != nil {
		t.Fatalf("%s: %v", c.ID(), err)
	}
	out := map[string]map[string]string{}
	for _, f := range fs {
		out[f.Params["path"]] = f.Params
	}
	return out
}

func TestXSSRawTextAndUnquotedContexts(t *testing.T) {
	got := findingsByPath(t, XSS{}, newEnv(t, depthLab(t)))
	for _, p := range []string{"/cmt", "/js", "/ta", "/ttl", "/unq"} {
		if got[p] == nil {
			t.Errorf("reflected XSS not detected on %s", p)
		}
	}
	for _, p := range []string{"/cmt-safe", "/js-safe", "/unq-safe"} {
		if got[p] != nil {
			t.Errorf("XSS reported on the encoded look-alike %s: %v", p, got[p])
		}
	}
	if got["/unq"] != nil && got["/unq"]["context"] != "attribute" {
		t.Errorf("unquoted attribute context = %q", got["/unq"]["context"])
	}
}

func TestParsedMarkerRawTextNeedsARealBreakOut(t *testing.T) {
	p := payload("xss.marker.rawtext").Value
	for name, body := range map[string]string{
		"comment":  "<!-- " + p + " -->",
		"script":   "<script>var a = '" + p + "';</script>",
		"textarea": "<textarea>" + p + "</textarea>",
		"title":    "<head><title>" + p + "</title></head>",
		"style":    "<style>/* " + p + " */</style>",
	} {
		if parsedMarker([]byte(body)) != "element" {
			t.Errorf("%s: unencoded break-out not seen", name)
		}
		if parsedMarker([]byte(strings.ReplaceAll(body, p, html.EscapeString(p)))) != "" {
			t.Errorf("%s: an encoded reflection was taken for a break-out", name)
		}
	}
	u := payload("xss.marker.unq").Value
	if parsedMarker([]byte(`<input value=`+u+`>`)) != "attribute" {
		t.Error("unquoted attribute break-out not seen")
	}
	if parsedMarker([]byte(`<input value="`+u+`">`)) != "" {
		t.Error("the unquoted marker inside a quoted value is no break-out")
	}
}

func TestSQLiDoubleQuotedString(t *testing.T) {
	got := findingsByPath(t, SQLi{}, newEnv(t, depthLab(t)), "/dq", "/dqb", "/num")
	if got["/dq"]["technique"] != "error" {
		t.Errorf("/dq (error shown): %v", got["/dq"])
	}
	if got["/dqb"]["technique"] != "boolean" {
		t.Errorf("/dqb (error hidden): %v", got["/dqb"])
	}
	if got["/num"] != nil {
		t.Errorf("/num reported: %v", got["/num"])
	}
}

func TestRedirectBackslashForms(t *testing.T) {
	got := findingsByPath(t, Redirect{}, newEnv(t, depthLab(t)), "/cont", "/cont-safe")
	if got["/cont"] == nil {
		t.Error("open redirect behind a '//'-only filter not detected")
	}
	if got["/cont-safe"] != nil {
		t.Errorf("strict own-path redirect reported: %v", got["/cont-safe"])
	}
}

func TestBrowserHost(t *testing.T) {
	https, _ := url.Parse("https://shop.example.test/login")
	plain, _ := url.Parse("http://shop.example.test/login")
	for _, c := range []struct {
		base *url.URL
		loc  string
		want string
	}{
		{https, "https://evil.test/", "evil.test"},
		{https, "//evil.test/x", "evil.test"},
		{https, `\\evil.test/x`, "evil.test"},
		{https, `/\evil.test/x`, "evil.test"},
		{https, " \t//evil.test", "evil.test"},
		{https, "/\tx/\n/evil.test", "shop.example.test"}, // "/x//evil.test": a path
		{https, `https:\\evil.test`, "evil.test"},
		{https, `https:\evil.test`, "shop.example.test"}, // same scheme, one slash: a path
		{https, "https:evil.test", "shop.example.test"},
		{https, `http:\evil.test`, "evil.test"}, // another scheme: any slashes, then the host
		{plain, `https:\evil.test`, "evil.test"},
		{plain, "/home", "shop.example.test"},
		{https, "home", "shop.example.test"},
		{https, "javascript:alert(1)", "shop.example.test"},
	} {
		if got := browserHost(c.base, c.loc); got != c.want {
			t.Errorf("browserHost(%s, %q) = %q, want %q", c.base, c.loc, got, c.want)
		}
	}
}
