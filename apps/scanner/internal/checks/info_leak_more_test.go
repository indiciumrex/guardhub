package checks

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// Real pages, captured from the frameworks themselves (local paths and host
// rewritten to neutral ones): ASP.NET Core 9 Developer Exception Page,
// Symfony 7.2 ErrorHandler debug and production 404s, Go 1.25
// runtime/debug.Stack output.
func capture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "info_leak", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func errorWith(status int, ctype, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", ctype)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func TestInfoLeakRealDebugPages(t *testing.T) {
	cases := []struct{ name, file, framework string }{
		{"aspnetcore", "aspnetcore-dev.html", "ASP.NET Core"},
		{"symfony", "symfony-dev-404.html", "Symfony"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := site(t, false, map[string]http.HandlerFunc{baselinePath: errorWith(500, "text/html; charset=utf-8", capture(t, tc.file))})
			fs := run(t, InfoLeak{}, srv.URL)
			requireKeys(t, fs, "debug_mode_enabled")
			if fs[0].Params["framework"] != tc.framework {
				t.Fatalf("framework %v", fs[0].Params)
			}
		})
	}
}

func TestInfoLeakGoStack(t *testing.T) {
	srv := site(t, false, map[string]http.HandlerFunc{baselinePath: errorWith(500, "text/plain; charset=utf-8", capture(t, "go-panic.txt"))})
	fs := run(t, InfoLeak{}, srv.URL)
	requireKeys(t, fs, "stack_trace_exposed")
	if f := fs[0]; f.Params["path"] != baselinePath {
		t.Fatalf("params %v", f.Params)
	}
	// CRLF line ends (a proxy or a Windows host) are the same trace
	crlf := "panic: boom\r\n\r\ngoroutine 7 [running]:\r\nmain.handler({0x0?, 0x0?})\r\n\t/app/main.go:18 +0x67\r\n"
	srv = site(t, false, map[string]http.HandlerFunc{baselinePath: errorWith(500, "text/plain", crlf)})
	requireKeys(t, run(t, InfoLeak{}, srv.URL), "stack_trace_exposed")
}

func TestInfoLeakRealNegatives(t *testing.T) {
	cases := map[string]string{
		// Symfony in production: its generic "An Error Occurred" page
		"symfony-prod": capture(t, "symfony-prod-404.html"),
		// prose about the frameworks and Go's runtime
		"prose": `<title>Debugging</title><p>An unhandled exception occurred while processing the request. is the heading of ASP.NET Core's page; Symfony Exception pages too.</p><pre>goroutine 1 [running]:</pre>`,
		// a goroutine header with no frame below it (a log excerpt in docs)
		"header-only": "goroutine 1 [running]:\nsee the docs\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			srv := site(t, false, map[string]http.HandlerFunc{baselinePath: errorWith(404, "text/html", body)})
			requireKeys(t, run(t, InfoLeak{}, srv.URL))
		})
	}
}

func TestInfoLeakServerVersionForms(t *testing.T) {
	cases := map[string]bool{
		"Jetty(9.4.51.v20230217)": true, // ZAP 10036's dotted version
		"Microsoft-IIS/10.0":      true,
		"Kestrel":                 false,
		"gunicorn":                false,
		"AmazonS3":                false,
	}
	for v, want := range cases {
		t.Run(v, func(t *testing.T) {
			srv := site(t, false, map[string]http.HandlerFunc{"/": func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Server", v) }})
			fs := run(t, InfoLeak{}, srv.URL)
			if want {
				requireKeys(t, fs, "server_version_disclosed")
			} else {
				requireKeys(t, fs)
			}
		})
	}
}

func TestInfoLeakPoweredByDigit(t *testing.T) {
	cases := map[string]bool{"PHP 8": true, "PHP/8.3.28": true, "Express": false, "ASP.NET": false, "Next.js": false}
	for v, want := range cases {
		t.Run(v, func(t *testing.T) {
			srv := site(t, false, map[string]http.HandlerFunc{"/": func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("X-Powered-By", v) }})
			fs := run(t, InfoLeak{}, srv.URL)
			if want {
				requireKeys(t, fs, "framework_version_disclosed")
			} else {
				requireKeys(t, fs)
			}
		})
	}
}

func TestPrivateIPIn(t *testing.T) {
	cases := []struct{ v, host, want string }{
		{"10.20.30.40:8080", "", "10.20.30.40"},
		{"http://192.168.10.5/index.html", "", "192.168.10.5"},
		{"1.1 172.31.255.1 (squid)", "", "172.31.255.1"},
		{"ip-10-0-1-5.eu-west-1.compute.internal", "", "10.0.1.5"},
		{"172.32.0.1", "", ""},       // outside 172.16/12
		{"172.15.0.1", "", ""},       // outside 172.16/12
		{"203.0.113.7", "", ""},      // public (TEST-NET-3)
		{"10.0.0.256", "", ""},       // not an address
		{"10.01.0.1", "", ""},        // leading zero: not dotted-decimal
		{"110.20.30.40", "", ""},     // 10. inside a longer number
		{"1.10.20.30.40", "", ""},    // part of a longer dotted string
		{"app-7.internal", "", ""},   // a name, no address
		{"10.1.2.3", "10.1.2.3", ""}, // the scanned host itself
		{"5; url=http://10.9.8.7/", "", "10.9.8.7"},
	}
	for _, c := range cases {
		if got := privateIPIn(c.v, c.host); got != c.want {
			t.Errorf("privateIPIn(%q, %q) = %q, want %q", c.v, c.host, got, c.want)
		}
	}
}

func TestInfoLeakInternalIP(t *testing.T) {
	srv := site(t, false, map[string]http.HandlerFunc{
		"/": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Backend-Server", "10.20.30.40:8080")
			w.Header().Set("X-Forwarded-For", "10.9.9.9") // request echo: not read
		},
		baselinePath: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Backend-Server", "10.20.30.41:8080") // same header again: one finding
			w.Header().Set("Via", "1.1 192.168.4.4")
			w.WriteHeader(404)
		},
	})
	fs := run(t, InfoLeak{}, srv.URL)
	requireKeys(t, fs, "internal_ip_disclosed", "internal_ip_disclosed")
	got := map[string]string{}
	for _, f := range fs {
		got[f.Params["header"]] = f.Params["value"]
	}
	if got["X-Backend-Server"] != "10.20.30.40" || got["Via"] != "192.168.4.4" {
		t.Fatalf("params %v", got)
	}
}
