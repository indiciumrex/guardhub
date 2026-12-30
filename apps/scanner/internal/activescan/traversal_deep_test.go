package activescan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
)

const winIni = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"

// winPath normalises a Windows path the way the file system would: either
// separator, case-insensitive, ".." resolved, never above the drive root.
func winPath(p string) string {
	p = strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	p = strings.TrimPrefix(p, "c:")
	return "c:" + path.Clean("/"+p)
}

// deepLab: one vulnerable endpoint for each new payload shape, each next to a
// safe look-alike, plus an endpoint whose page always shows win.ini.
func deepLab(t *testing.T) *httptest.Server {
	t.Helper()
	unix := map[string]string{
		"/var/www/files/report.txt": "all systems nominal",
		"/etc/passwd":               "root:x:0:0:root:/root:/bin/bash\n",
	}
	win := map[string]string{
		`c:/inetpub/files/report.txt`: "all systems nominal",
		`c:/windows/win.ini`:          winIni,
	}
	serve := func(w http.ResponseWriter, body string, ok bool) {
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<!doctype html><html><body>` +
			`<a href="/win?file=report.txt">a</a><a href="/win-abs?path=C:\inetpub\files\report.txt">b</a>` +
			`<a href="/strip?file=report.txt">c</a><a href="/decode?file=report.txt">d</a>` +
			`<a href="/win-safe?file=report.txt">e</a><a href="/strip-safe?file=report.txt">f</a>` +
			`<a href="/decode-safe?file=report.txt">g</a><a href="/ini-doc?file=report.txt">h</a>` +
			`<a href="/fallback?file=report.txt">i</a>` +
			`</body></html>`))
	})
	// VULN: joined to the folder with Windows path rules
	mux.HandleFunc("/win", func(w http.ResponseWriter, r *http.Request) {
		b, ok := win[winPath(`c:\inetpub\files\`+r.URL.Query().Get("file"))]
		serve(w, b, ok)
	})
	// VULN: read as a whole Windows path
	mux.HandleFunc("/win-abs", func(w http.ResponseWriter, r *http.Request) {
		b, ok := win[winPath(r.URL.Query().Get("path"))]
		serve(w, b, ok)
	})
	// VULN: deletes "../" once, then joins
	mux.HandleFunc("/strip", func(w http.ResponseWriter, r *http.Request) {
		f := strings.ReplaceAll(r.URL.Query().Get("file"), "../", "")
		b, ok := unix[path.Clean("/var/www/files/"+f)]
		serve(w, b, ok)
	})
	// VULN: refuses "..", then decodes a second time
	mux.HandleFunc("/decode", func(w http.ResponseWriter, r *http.Request) {
		f := r.URL.Query().Get("file")
		if strings.Contains(f, "..") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f, _ = url.PathUnescape(f)
		b, ok := unix[path.Clean("/var/www/files/"+f)]
		serve(w, b, ok)
	})
	// SAFE: Windows basename
	mux.HandleFunc("/win-safe", func(w http.ResponseWriter, r *http.Request) {
		f := strings.ReplaceAll(r.URL.Query().Get("file"), `\`, "/")
		b, ok := win[`c:/inetpub/files/`+strings.ToLower(path.Base(f))]
		serve(w, b, ok)
	})
	// SAFE: deletes "../" until none is left, and refuses an absolute path
	mux.HandleFunc("/strip-safe", func(w http.ResponseWriter, r *http.Request) {
		f := r.URL.Query().Get("file")
		for strings.Contains(f, "../") {
			f = strings.ReplaceAll(f, "../", "")
		}
		if strings.HasPrefix(f, "/") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b, ok := unix[path.Clean("/var/www/files/"+f)]
		serve(w, b, ok)
	})
	// SAFE: decodes first, then refuses ".."
	mux.HandleFunc("/decode-safe", func(w http.ResponseWriter, r *http.Request) {
		f, _ := url.PathUnescape(r.URL.Query().Get("file"))
		if strings.Contains(f, "..") || strings.HasPrefix(f, "/") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b, ok := unix["/var/www/files/"+f]
		serve(w, b, ok)
	})
	// SAFE: a help page that always prints a sample win.ini, whatever the parameter
	mux.HandleFunc("/ini-doc", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<pre>" + winIni + "</pre>"))
	})
	// SAFE: any name it does not know gets a sample win.ini (so the harmless control gets it too)
	mux.HandleFunc("/fallback", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("file") == "report.txt" {
			_, _ = w.Write([]byte("all systems nominal"))
			return
		}
		_, _ = w.Write([]byte(winIni))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// Each new payload shape is found where it works and nowhere else.
func TestTraversalDeepVariants(t *testing.T) {
	env := newEnv(t, deepLab(t))
	fs, err := Traversal{}.Run(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fs {
		got = append(got, f.Params["path"])
	}
	sort.Strings(got)
	want := []string{"/decode", "/strip", "/win", "/win-abs"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("reported %v, want %v", got, want)
	}
}

// winIniSig needs all three section headers, each alone on its line.
func TestWinIniSig(t *testing.T) {
	if winIniSig([]byte(winIni)) == "" {
		t.Error("missed a real win.ini")
	}
	for _, s := range []string{
		"[fonts]\n[extensions]\n",                         // two of three
		"see [fonts] [extensions] [mci extensions] below", // not on their own lines
		"[fonts]x\n[extensions]\n[mci extensions]\n",
	} {
		if winIniSig([]byte(s)) != "" {
			t.Errorf("matched %q", s)
		}
	}
}

// A value that is a whole URL or a route gets the two original payloads only:
// the filter bypasses and Windows paths are for file names, and on redirect or
// fetch targets they would only spend the scan's budget.
func TestTraversalURLValuesGetOriginalPayloadsOnly(t *testing.T) {
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<a href="/go?url=https://example.invalid/x">a</a><a href="/out?to=//example.invalid/y">b</a><a href="/back?url=/home">c</a>`))
	})
	for _, p := range []string{"/go", "/out", "/back"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			_, _ = w.Write([]byte("bye"))
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	env := newEnv(t, srv)
	hits.Store(0) // discovery's own fetches are not this check's
	if _, err := (Traversal{}).Run(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	// per value: the baseline and traversal.rel, traversal.abs
	if got := hits.Load(); got != 3*3 {
		t.Fatalf("%d requests to the three URL- or route-valued points, want 9", got)
	}
}

func TestTraversalNamesFile(t *testing.T) {
	for v, want := range map[string]bool{
		"report.txt":                         true,
		"files/2024/report.pdf":              true,
		`C:\inetpub\files\report.txt`:        true,
		"../../etc/passwd.bak":               true,
		"/home":                              false,
		"/home/":                             false,
		"next":                               false,
		"https://example.invalid/report.txt": false,
		"//example.invalid/a.php":            false,
		"v1.2/docs":                          false,
		"":                                   false,
	} {
		if got := namesFile(v); got != want {
			t.Errorf("namesFile(%q) = %v, want %v", v, got, want)
		}
	}
}
