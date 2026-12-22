package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
	"github.com/hksolutions/guardhub/apps/scanner/internal/rdap"
)

type tpEnv struct {
	mu       sync.Mutex
	registry map[string]string // domain -> status ("" = registered and fine, "404", "503")
	asked    []string          // domains the registry was asked about
	paths    []string          // requests to the site
}

// runScripts scans a page whose <head> is head. DNS knows only the records in
// rrs; every other name does not exist.
func runScripts(t *testing.T, head string, registry map[string]string, rrs ...string) ([]evidence.Finding, *tpEnv, error) {
	t.Helper()
	e := &tpEnv{registry: registry}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.paths = append(e.paths, r.Host+r.URL.Path)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!doctype html><html><head><title>x</title>" + head + "</head><body><p>x</p></body></html>"))
	}))
	t.Cleanup(site.Close)
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		domain := strings.TrimPrefix(r.URL.Path, "/domain/")
		e.asked = append(e.asked, domain)
		w.Header().Set("Content-Type", "application/rdap+json")
		status := e.registry[domain]
		switch status {
		case "404":
			w.WriteHeader(404)
			return
		case "503":
			w.WriteHeader(503)
			return
		case "":
			status = "client transfer prohibited"
		}
		_, _ = w.Write([]byte(`{"objectClassName":"domain","ldhName":"` + domain + `","status":["` + status + `"]}`))
	}))
	t.Cleanup(reg.Close)
	f := newFakeDNS(t)
	f.configure(func(f *fakeDNS) { f.add(rrs...) })
	client := probe.New(probe.Options{AllowPrivateHosts: []string{"127.0.0.1"}, HostRPS: 1000, HostBurst: 1000,
		Timeout: 2 * time.Second, DNSServer: f.addr})
	t.Cleanup(client.Close)
	target, err := NewTarget(site.URL, client)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := ThirdPartyScripts{RDAP: rdap.New(reg.URL, "", http.DefaultTransport, time.Second)}.Run(context.Background(), target)
	validateFindings(t, fs)
	return fs, e, err
}

func TestThirdPartyScripts(t *testing.T) {
	src := func(hosts ...string) string {
		var b strings.Builder
		for _, h := range hosts {
			b.WriteString(`<script src="http://` + h + `/w.js"></script>`)
		}
		return b.String()
	}
	gone := map[string]string{"gone.example": "404", "lost.example": "404"}
	cases := []struct {
		name, head string
		registry   map[string]string
		rrs        []string
		want       []string // "key domain"
		asked      []string
	}{
		{"unregistered", src("cdn.gone.example"), gone, nil, []string{"script_domain_unregistered gone.example"}, []string{"gone.example"}},
		{"two scripts, one domain", src("a.gone.example", "b.gone.example", "a.gone.example"), gone, nil, []string{"script_domain_unregistered gone.example"}, []string{"gone.example"}},
		{"two domains", src("cdn.gone.example", "lost.example"), gone, nil, []string{"script_domain_unregistered gone.example", "script_domain_unregistered lost.example"}, []string{"gone.example", "lost.example"}},
		{"alias to a lost domain", src("w.vendor.example"), gone, []string{"w.vendor.example. 60 IN CNAME edge.lost.example."}, []string{"script_domain_unregistered lost.example"}, []string{"lost.example"}},
		{"about to be deleted", src("cdn.gone.example"), map[string]string{"gone.example": "redemption period"}, nil, []string{"script_domain_lapsing gone.example"}, []string{"gone.example"}},
		{"pending delete", src("cdn.gone.example"), map[string]string{"gone.example": "pendingDelete"}, nil, []string{"script_domain_lapsing gone.example"}, []string{"gone.example"}},
		{"it resolves", src("cdn.live.example"), gone, []string{"cdn.live.example. 60 IN A 192.0.2.1"}, nil, nil},
		{"only the name is gone", src("old.live.example"), gone, []string{"live.example. 60 IN NS ns.live.example."}, nil, nil},
		{"registered, no DNS", src("cdn.parked.example"), gone, nil, nil, []string{"parked.example"}},
		{"integrity", `<script src="http://cdn.gone.example/w.js" integrity="sha384-abc"></script>`, gone, nil, nil, nil},
		{"not loaded", `<!-- ` + src("cdn.gone.example") + ` --><template>` + src("cdn.gone.example") + `</template><noscript>` + src("cdn.gone.example") +
			`</noscript><script type="text/template" src="http://cdn.gone.example/w.js"></script><script>var s = '<script src="http://cdn.gone.example/w.js">'</script>`, gone, nil, nil, nil},
		{"links and images are not loaded resources", `<a href="http://cdn.gone.example/">x</a><img src="http://cdn.gone.example/x.png"><link rel="icon" href="http://cdn.gone.example/f.ico">`, gone, nil, nil, nil},
		{"stylesheet", `<link rel="stylesheet" href="http://cdn.gone.example/x.css">`, gone, nil, []string{"resource_domain_unregistered gone.example"}, []string{"gone.example"}},
		{"frame", `<iframe src="http://w.gone.example/embed"></iframe>`, gone, nil, []string{"resource_domain_unregistered gone.example"}, []string{"gone.example"}},
		{"lapsing stylesheet", `<link rel="stylesheet" href="http://cdn.gone.example/x.css">`, map[string]string{"gone.example": "pending delete"}, nil, []string{"resource_domain_lapsing gone.example"}, []string{"gone.example"}},
		{"stylesheet with integrity", `<link rel="stylesheet" href="http://cdn.gone.example/x.css" integrity="sha384-abc">`, gone, nil, nil, nil},
		{"a script on the same host wins", `<link rel="stylesheet" href="http://cdn.gone.example/x.css">` + src("cdn.gone.example"), gone, nil, []string{"script_domain_unregistered gone.example"}, []string{"gone.example"}},
		{"preloads and import maps only name a script", `<link rel="preload" as="script" href="http://a.gone.example/p.js"><link rel="modulepreload" href="http://b.gone.example/m.js">` +
			`<script type="importmap">{"imports":{"x":"http://c.gone.example/x.js"}}</script>`, gone, nil, nil, nil},
		{"address and handed-out name", src("192.0.2.7", "someone.github.io"), gone, nil, nil, nil},
		{"module", `<script type="module" src="http://cdn.gone.example/w.js"></script>`, gone, nil, []string{"script_domain_unregistered gone.example"}, []string{"gone.example"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs, e, err := runScripts(t, tc.head, tc.registry, tc.rrs...)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range fs {
				got = append(got, f.FindingKey+" "+f.Params["domain"])
				if strings.HasPrefix(f.FindingKey, "resource_") && (f.Params["resource"] == "" || f.Params["kind"] == "") {
					t.Errorf("resource finding without resource/kind: %+v", f.Params)
				}
			}
			sort.Strings(got)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("findings %q, want %q", got, tc.want)
			}
			if strings.Join(e.asked, ",") != strings.Join(tc.asked, ",") {
				t.Errorf("registry asked about %q, want %q", e.asked, tc.asked)
			}
			// the founder's condition: only the site itself is fetched, once
			if len(e.paths) != 1 || !strings.HasPrefix(e.paths[0], "127.0.0.1") {
				t.Errorf("HTTP requests %q", e.paths)
			}
		})
	}
}

// A registry that does not answer makes the check fail, without hiding what
// was proved for the other domain.
func TestThirdPartyScriptsRegistryDown(t *testing.T) {
	fs, _, err := runScripts(t, `<script src="http://down.example/a.js"></script><script src="http://gone.example/b.js"></script>`,
		map[string]string{"down.example": "503", "gone.example": "404"})
	requireKeys(t, fs, "script_domain_unregistered")
	if err == nil {
		t.Error("no error")
	}
}

// A failed lookup is not a missing domain: the registry is not even asked.
func TestThirdPartyScriptsDNSFailure(t *testing.T) {
	f := newFakeDNS(t)
	f.configure(func(f *fakeDNS) { f.servfail["gone.example.|NS"] = true })
	client := probe.New(probe.Options{HostRPS: 1000, HostBurst: 1000, Timeout: time.Second, DNSServer: f.addr})
	defer client.Close()
	gone, err := domainGone(context.Background(), &dnsLookups{t: Target{Probe: client}}, "gone.example")
	if gone || err != nil {
		t.Errorf("gone %v, err %v", gone, err)
	}
}

// The host cap keeps scripts: ten script hosts and a stylesheet host leave the stylesheet out.
func TestThirdPartyScriptsCapKeepsScripts(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<link rel="stylesheet" href="http://cdn.lost.example/x.css">`)
	for i := range 10 {
		b.WriteString(`<script src="http://h` + string(rune('a'+i)) + `.gone.example/w.js"></script>`)
	}
	fs, e, err := runScripts(t, b.String(), map[string]string{"gone.example": "404", "lost.example": "404"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].FindingKey != "script_domain_unregistered" || strings.Join(e.asked, ",") != "gone.example" {
		t.Fatalf("findings %+v, asked %q", fs, e.asked)
	}
}
