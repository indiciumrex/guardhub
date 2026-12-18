package activescan

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
)

// rawRedirect writes a 302 whose Location carries v as the server got it,
// line breaks included (net/http itself would turn them into spaces): the
// shape of a hand-built header in a vulnerable application. Test scaffolding.
func rawRedirect(t *testing.T, w http.ResponseWriter, v string) {
	t.Helper()
	rawResponse(t, w, "302 Found", "Location: /landing?to="+v)
}

// rawResponse writes status and one hand-built header line as given.
func rawResponse(t *testing.T, w http.ResponseWriter, status, header string) {
	t.Helper()
	hj, ok := w.(http.Hijacker)
	if !ok {
		t.Fatal("no hijacker")
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = buf.WriteString("HTTP/1.1 " + status + "\r\n" + header + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	_ = buf.Flush()
}

func crlfServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var landings atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/go?to=home">go</a><a href="/lfonly?to=home">lf</a>` +
			`<a href="/strip?to=home">strip</a><a href="/echo?q=hi">echo</a><a href="/always?x=1">always</a>` +
			`<a href="/cookie?l=en">cookie</a><a href="/runon?x=1">runon</a></body></html>`))
	})
	// VULN: the parameter goes into Location as it came
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) { rawRedirect(t, w, r.URL.Query().Get("to")) })
	// VULN (bare LF only): CR is removed, LF is kept
	mux.HandleFunc("/lfonly", func(w http.ResponseWriter, r *http.Request) {
		rawRedirect(t, w, strings.ReplaceAll(r.URL.Query().Get("to"), "\r", ""))
	})
	// SAFE: net/http's own header writing (line breaks become spaces)
	mux.HandleFunc("/strip", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/landing?to="+r.URL.Query().Get("to"), http.StatusFound)
	})
	// SAFE: the text is only in the body
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<pre>" + r.URL.Query().Get("q") + "</pre>"))
	})
	// VULN: the parameter goes into a cookie as it came; the rest of the line follows the injected header
	mux.HandleFunc("/cookie", func(w http.ResponseWriter, r *http.Request) {
		rawResponse(t, w, "200 OK", "Set-Cookie: lang="+r.URL.Query().Get("l")+"; Path=/")
	})
	// DECOY: GuardHub's header name with the mark run into more characters, never ours
	mux.HandleFunc("/runon", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Guardhub-Crlf", "gh7c1x9")
		_, _ = w.Write([]byte("ok"))
	})
	// DECOY: always sends GuardHub's header itself (the control has it too)
	mux.HandleFunc("/always", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Guardhub-Crlf", "gh7c1")
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/landing", func(w http.ResponseWriter, _ *http.Request) {
		landings.Add(1)
		_, _ = w.Write([]byte("landed"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &landings
}

func TestCRLFFindsOnlyInjectableHeaders(t *testing.T) {
	srv, landings := crlfServer(t)
	env := newEnv(t, srv)
	landings.Store(0) // discovery may follow /strip; the check itself must not follow anything
	fs, err := CRLF{}.Run(t.Context(), env)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fs {
		if f.FindingKey != "header_injection" {
			t.Errorf("key %q", f.FindingKey)
		}
		got = append(got, f.Params["path"]+"?"+f.Params["param"])
	}
	sort.Strings(got)
	if strings.Join(got, ",") != "/cookie?l,/go?to,/lfonly?to" {
		t.Fatalf("findings %v", got)
	}
	if n := landings.Load(); n != 0 {
		t.Errorf("a redirect was followed %d times", n)
	}
}

func TestCRLFCleanNoFinding(t *testing.T) {
	env := newEnv(t, labServer(t))
	for _, f := range runCheck(t, CRLF{}, env) {
		t.Fatalf("false positive on a clean target: %+v", f)
	}
}
