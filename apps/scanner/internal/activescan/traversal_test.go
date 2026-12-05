package activescan

import (
	"net/http"
	"net/http/httptest"
	"path"
	"testing"
)

// lfiServer serves a document folder with one endpoint that joins the file
// parameter to the base folder without sanitising (so ../ escapes and reads a
// system file), and one that calls basename first (so ../ cannot escape).
func lfiServer(t *testing.T) *httptest.Server {
	t.Helper()
	fs := map[string]string{
		"/var/www/files/report.txt": "all systems nominal",
		"/etc/passwd":               "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<!doctype html><html><body>` +
			`<a href="/read?file=report.txt">r</a><a href="/safe?file=report.txt">s</a>` +
			`</body></html>`))
	})
	mux.HandleFunc("/read", func(w http.ResponseWriter, r *http.Request) {
		if body, ok := fs[path.Clean("/var/www/files/"+r.URL.Query().Get("file"))]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/safe", func(w http.ResponseWriter, r *http.Request) {
		if body, ok := fs["/var/www/files/"+path.Base(r.URL.Query().Get("file"))]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// The check discloses the system file through the unsanitised parameter and
// reports it; the basename-guarded endpoint is never reported.
func TestTraversalFindsAndSpares(t *testing.T) {
	env := newEnv(t, lfiServer(t))
	got := keys(runCheck(t, Traversal{}, env))
	if !got["active_path_traversal/path_traversal"] {
		t.Fatalf("path traversal not detected on the vulnerable endpoint: %v", got)
	}
	// exactly one finding: the safe endpoint must not be reported
	fs := runCheck(t, Traversal{}, env)
	n := 0
	for _, f := range fs {
		if f.CheckID == "active_path_traversal" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("expected exactly one traversal finding (the /read endpoint), got %d", n)
	}
}

// A clean target (no parameter reaches a file) yields nothing, and the probe
// never discloses the signature on its own.
func TestTraversalCleanNoFinding(t *testing.T) {
	env := newEnv(t, labServer(t)) // reflect/find/safe: none reads a file
	for _, f := range runCheck(t, Traversal{}, env) {
		if f.CheckID == "active_path_traversal" {
			t.Fatalf("false positive on a clean target: %+v", f)
		}
	}
}

// passwdRe matches a real passwd root line and not ordinary page text.
func TestPasswdRe(t *testing.T) {
	if !passwdRe.MatchString("root:x:0:0:root:/root:/bin/bash") {
		t.Error("passwdRe missed a real passwd line")
	}
	for _, s := range []string{"root user logged in", "the root:of the problem", "password: 0000", "chroot:x:0:0"} {
		if passwdRe.MatchString(s) {
			t.Errorf("passwdRe matched ordinary text: %q", s)
		}
	}
}
