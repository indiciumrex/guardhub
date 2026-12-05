package activescan

import (
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var arithRe = regexp.MustCompile(`\$\(\((\d+)\*(\d+)\)\)`)

// shellLike stands in for a shell that receives the input: it expands
// $((a*b)) the way sh does. (A real shell is used in the lab, avlab site_cmdi.)
func shellLike(s string) string {
	return arithRe.ReplaceAllStringFunc(s, func(m string) string {
		p := arithRe.FindStringSubmatch(m)
		a, _ := strconv.Atoi(p[1])
		b, _ := strconv.Atoi(p[2])
		return strconv.Itoa(a * b)
	})
}

func cmdiServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/lookup?host=example">l</a>` +
			`<a href="/safe?host=example">s</a><a href="/cached?host=example">c</a></body></html>`))
	})
	// VULN: the input reaches a shell
	mux.HandleFunc("/lookup", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<pre>" + html.EscapeString(shellLike("Looking up "+r.URL.Query().Get("host"))) + "</pre>"))
	})
	// SAFE: reflected, never evaluated
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<pre>Looking up " + html.EscapeString(r.URL.Query().Get("host")) + "</pre>"))
	})
	// DECOY: shows a fixed marker for anything that looks like ours (a cache, a canned page):
	// the control's different multiplier never appears, so it must not be reported
	mux.HandleFunc("/cached", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("host"), "gh7c") {
			_, _ = w.Write([]byte("<pre>gh7c1337x</pre>"))
			return
		}
		_, _ = w.Write([]byte("<pre>ok</pre>"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestCmdIFindsOnlyEvaluatingEndpoint(t *testing.T) {
	env := newEnv(t, cmdiServer(t))
	fs, err := CmdI{}.Run(t.Context(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("want exactly one finding (/lookup), got %d: %+v", len(fs), fs)
	}
	if fs[0].CheckID != "active_cmdi" || fs[0].FindingKey != "command_injection" || fs[0].Params["path"] != "/lookup" || fs[0].Params["param"] != "host" {
		t.Fatalf("unexpected finding: %+v", fs[0])
	}
}

func TestCmdICleanNoFinding(t *testing.T) {
	env := newEnv(t, labServer(t)) // reflect/find/safe: nothing evaluates input as a shell
	for _, f := range runCheck(t, CmdI{}, env) {
		t.Fatalf("false positive on a clean target: %+v", f)
	}
}

// A shell's own syntax error is not a database error: busybox/ash answer a lone
// quote with "unterminated quoted string" (Gate M, av-cmdi /lookup?host was
// reported as SQL injection). PostgreSQL's wording keeps matching.
func TestSQLErrorReIgnoresShellErrors(t *testing.T) {
	for _, s := range []string{
		"sh: syntax error: unterminated quoted string",
		"/bin/sh: 1: Syntax error: Unterminated quoted string",
		"bash: -c: line 1: unexpected EOF while looking for matching `''",
	} {
		if sqlErrorRe.MatchString(s) {
			t.Errorf("shell error read as a SQL error: %q", s)
		}
	}
	for _, s := range []string{
		`ERROR:  unterminated quoted string at or near "'"`,
		"You have an error in your SQL syntax; check the manual",
		`near "'": syntax error`,
	} {
		if !sqlErrorRe.MatchString(s) {
			t.Errorf("database error not recognised: %q", s)
		}
	}
}
