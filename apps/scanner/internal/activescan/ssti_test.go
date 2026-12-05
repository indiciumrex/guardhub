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

var curlyRe = regexp.MustCompile(`\{\{(\d+)\*(\d+)\}\}`)

// templateLike stands in for a template engine compiling its input: it
// evaluates {{a*b}}. (A toy engine is used in the lab, avlab site_ssti.)
func templateLike(s string) string {
	return curlyRe.ReplaceAllStringFunc(s, func(m string) string {
		p := curlyRe.FindStringSubmatch(m)
		a, _ := strconv.Atoi(p[1])
		b, _ := strconv.Atoi(p[2])
		return strconv.Itoa(a * b)
	})
}

func sstiServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/greet?name=guest">g</a>` +
			`<a href="/safe?name=guest">s</a><a href="/canned?name=guest">c</a></body></html>`))
	})
	// VULN: the input is compiled into the template
	mux.HandleFunc("/greet", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<p>" + templateLike("Hello "+html.EscapeString(r.URL.Query().Get("name"))) + "</p>"))
	})
	// SAFE: passed in as data, reflected encoded
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<p>Hello " + html.EscapeString(r.URL.Query().Get("name")) + "</p>"))
	})
	// DECOY: a canned answer for anything marker-like; the control's 1351 never appears
	mux.HandleFunc("/canned", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("name"), "gh7s") {
			_, _ = w.Write([]byte("<p>gh7s1337x</p>"))
			return
		}
		_, _ = w.Write([]byte("<p>ok</p>"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestSSTIFindsOnlyEvaluatingEndpoint(t *testing.T) {
	env := newEnv(t, sstiServer(t))
	fs, err := SSTI{}.Run(t.Context(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].FindingKey != "template_injection" || fs[0].Params["path"] != "/greet" || fs[0].Params["param"] != "name" {
		t.Fatalf("want exactly one template_injection on /greet?name, got %+v", fs)
	}
}

func TestSSTICleanNoFinding(t *testing.T) {
	env := newEnv(t, labServer(t))
	for _, f := range runCheck(t, SSTI{}, env) {
		t.Fatalf("false positive on a clean target: %+v", f)
	}
}
