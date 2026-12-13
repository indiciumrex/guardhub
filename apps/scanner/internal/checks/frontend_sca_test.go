package checks

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/deps"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

func fscaOSV(t *testing.T) *deps.OSV {
	t.Helper()
	return fakeOSV(t, map[string][]string{
		"npm|moment|2.30.1":    {"GHSA-moment-0001"},
		"npm|dompurify|3.2.4":  {"GHSA-purify-0001"},
		"npm|lodash|4.17.21":   {"GHSA-lodash-0001"},
		"npm|bootstrap|3.4.1":  {"GHSA-boot-00001"},
		"npm|jquery|1.12.4":    {"GHSA-gxr4-xjj5-5px2"},
		"npm|jquery-ui|1.12.1": {"GHSA-h6gj-6jjq-h8g9"},
	}, map[string]map[string]any{
		"GHSA-moment-0001":    osvRecord("GHSA-moment-0001", "npm", "moment", "MODERATE", "2.30.2"),
		"GHSA-purify-0001":    osvRecord("GHSA-purify-0001", "npm", "dompurify", "MODERATE", "3.2.5"),
		"GHSA-lodash-0001":    osvRecord("GHSA-lodash-0001", "npm", "lodash", "MODERATE", "4.17.23"),
		"GHSA-boot-00001":     osvRecord("GHSA-boot-00001", "npm", "bootstrap", "MODERATE", "4.0.0"),
		"GHSA-gxr4-xjj5-5px2": osvRecord("GHSA-gxr4-xjj5-5px2", "npm", "jquery", "MODERATE", "3.5.0", "CVE-2020-11022"),
		"GHSA-h6gj-6jjq-h8g9": osvRecord("GHSA-h6gj-6jjq-h8g9", "npm", "jquery-ui", "MODERATE", "1.13.0", "CVE-2021-41184"),
	})
}

// Minified forms as esbuild 0.24 and terser 5.36 emit them for the npm packages
// (moment 2.30.1, dompurify 3.2.4, lodash 4.17.21, bootstrap 3.4.1), cut to the marker.
const (
	momentEsbuild  = `return y.version="2.30.1",B(pe),y.fn=x,y.min=Tu,y.max=Mu,y.now=Au,y.utc=$e,y.unix=Bt,y.months=Aa,y.isDate=Ue,y.locale=Sn,y.invalid=et,y.duration=Q,y.isMoment=Le,y.weekdays=lo`
	momentTerser   = `n._d=new Date(ht(t))})),r.version="2.30.1",t=Le,r.fn=Nn,r.min=function(){return Ue("isBefore",[].slice.call(arguments,0))},r.max=function(){return Ue("isAfter",[].slice.call(arguments,0))},r.now=function(){return Date.now?Date.now():+new Date},r.utc=p,r.isMoment=c,`
	momentSource   = "hooks.version = '2.30.1';\n\nsetHookCallback(createLocal);\n\nhooks.fn = proto;\nhooks.min = min;\nhooks.max = max;\nhooks.isMoment = isMoment;\n"
	purifyMin      = `y=P=>qf(P);if(y.version="3.2.4",y.removed=[],!h||!h.document)return y.isSupported=!1,y;`
	lodashEsbuild  = `(function(){var h,y="4.17.21",B=200,Y="Unsupported core-js use. Try https://npms.io/search?q=ponyfill.",$="Expected a function"`
	lodashTerser   = `{chain:!1}),jn.VERSION="4.17.21",xe(["bind","bindKey","curry","curryRight","partial","partialRight"],(function(t){jn[t].placeholder=jn})),`
	bootstrapAlert = `i=function(i){t(i).on("click",e,this.close)};i.VERSION="3.4.1",i.TRANSITION_DURATION=150,i.prototype.close=function(e){var o=t(this)`
)

func TestBundleVersionsMinifiedForms(t *testing.T) {
	cases := map[string][2]string{
		momentEsbuild:  {"moment", "2.30.1"},
		momentTerser:   {"moment", "2.30.1"},
		momentSource:   {"moment", "2.30.1"},
		purifyMin:      {"dompurify", "3.2.4"},
		lodashEsbuild:  {"lodash", "4.17.21"},
		lodashTerser:   {"lodash", "4.17.21"},
		bootstrapAlert: {"bootstrap", "3.4.1"},
	}
	for body, want := range cases {
		got := bundleVersions([]byte("!function(){" + body + "}();"))
		if len(got) != 1 || got[0].npm != want[0] || got[0].version != want[1] {
			t.Errorf("%.40s...: got %+v, want %v", body, got, want)
		}
	}
}

func TestBundleVersionsLookAlikes(t *testing.T) {
	for _, body := range []string{
		// a version next to unrelated code
		`e.version="2.30.1",init(),e.fn=x,e.isReady=!0`,
		// moment's shape, but the identifiers are different objects
		`a.version="2.30.1",B(pe),b.fn=x,c.isMoment=Le`,
		// DOMPurify's shape on two objects
		`a.version="3.2.4",b.removed=[]`,
		// a version declared before LARGE_ARRAY_SIZE-like code that is not lodash's
		`var v="4.17.21",n=200,m="Unsupported operation"`,
		// lodash's method list without the VERSION assignment right before it
		`jn.NAME="4.17.21",xe(["bind","bindKey","curry","curryRight","partial","partialRight"])`,
		// Bootstrap 4+ is not read from bundles (its plugins have no TRANSITION_DURATION=150 + close)
		`i.VERSION="4.6.2",i.TRANSITION_DURATION=150,i.prototype.close=function(){}`,
		`i.VERSION="3.4.1",i.TRANSITION_DURATION=300,i.prototype.show=function(){}`,
		// prose
		`// we bundle moment 2.30.1 and lodash 4.17.21; DOMPurify.version = 3.2.4`,
	} {
		if got := bundleVersions([]byte(body)); len(got) != 0 {
			t.Errorf("%q: got %+v, want nothing", body, got)
		}
	}
}

func TestFrontendSCABundledAndBanner(t *testing.T) {
	var tags strings.Builder
	routes := map[string]http.HandlerFunc{}
	// eight filler scripts first: js_libraries stops after six fetches, frontend_sca does not
	for i := 0; i < 8; i++ {
		p := fmt.Sprintf("/static/chunk%d.js", i)
		fmt.Fprintf(&tags, `<script src="%s"></script>`, p)
		routes[p] = js("console.log(1)")
	}
	tags.WriteString(`<script src="/static/vendor.js"></script><script src="/static/jquery.min.js"></script><script src="https://code.jquery.com/ui/1.12.1/jquery-ui.min.js"></script>`)
	// a bundle past the probe's 256 KiB page cap, the libraries at its end
	routes["/static/vendor.js"] = js(strings.Repeat("/* app */ var a=1;\n", 20000) + momentEsbuild + ";" + purifyMin + lodashTerser + bootstrapAlert)
	routes["/static/jquery.min.js"] = js("/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\n!function(a,b){}")
	routes["/"] = html(`<!doctype html><title>App</title>` + tags.String())
	srv := site(t, false, routes)
	fs := run(t, FrontendSCA{OSV: fscaOSV(t)}, srv.URL)
	got := map[string]string{}
	for _, f := range fs {
		if f.CheckID != evidence.CheckFrontendSca || f.FindingKey != "vulnerable_js_library" {
			t.Fatalf("finding %s/%s", f.CheckID, f.FindingKey)
		}
		got[f.Params["library"]+"@"+f.Params["version"]] = f.Params["script"]
	}
	want := map[string]string{
		"moment@2.30.1": "/static/vendor.js", "dompurify@3.2.4": "/static/vendor.js", "lodash@4.17.21": "/static/vendor.js",
		"bootstrap@3.4.1": "/static/vendor.js", "jquery@1.12.4": "/static/jquery.min.js", "jquery-ui@1.12.1": "https://code.jquery.com/ui/1.12.1/jquery-ui.min.js",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, suffix := range want {
		if !strings.HasSuffix(got[k], suffix) {
			t.Errorf("%s at %q, want ...%s", k, got[k], suffix)
		}
	}
	// js_libraries, same site: its declared scope (first 10 tags, 6 fetches, 256 KiB) reaches none of them
	legacy := run(t, JSLibraries{OSV: fscaOSV(t)}, srv.URL)
	if len(legacy) != 0 {
		t.Fatalf("js_libraries findings %v", legacy)
	}
}

func TestFrontendSCAOwnsTheLegacyFinding(t *testing.T) {
	legacy := evidence.Finding{CheckID: evidence.CheckJsLibraries, FindingKey: "vulnerable_js_library"}
	owner := evidence.Finding{CheckID: evidence.CheckFrontendSca, FindingKey: "vulnerable_js_library"}
	if got := ApplyOwnership([]evidence.Finding{legacy, owner}, map[string]bool{evidence.CheckJsLibraries: true, evidence.CheckFrontendSca: true}); len(got) != 1 || got[0].CheckID != evidence.CheckFrontendSca {
		t.Fatalf("both ran: %v", got)
	}
	if got := ApplyOwnership([]evidence.Finding{legacy}, map[string]bool{evidence.CheckJsLibraries: true}); len(got) != 1 {
		t.Fatalf("frontend_sca off: the legacy finding must stay, got %v", got)
	}
}

// TestBundleVersionsRealBundles checks the markers on real bundles when
// FSCA_BUNDLES names a directory of .js files with an expect.txt
// ("file npm@version ..." per line); skipped otherwise.
func TestBundleVersionsRealBundles(t *testing.T) {
	dir := os.Getenv("FSCA_BUNDLES")
	if dir == "" {
		t.Skip("FSCA_BUNDLES not set")
	}
	exp, err := os.ReadFile(dir + "/expect.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(exp)), "\n") {
		parts := strings.Fields(line)
		body, err := os.ReadFile(dir + "/" + parts[0])
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, h := range bundleVersions(body) {
			got = append(got, h.npm+"@"+h.version)
		}
		if strings.Join(got, " ") != strings.Join(parts[1:], " ") {
			t.Errorf("%s: got %v, want %v", parts[0], got, parts[1:])
		}
	}
}

// fscaBudgetSite: a home page with n small same-origin scripts, jquery 1.12.4 last.
func fscaBudgetSite(t *testing.T, n int) string {
	t.Helper()
	var tags strings.Builder
	routes := map[string]http.HandlerFunc{}
	for i := 0; i < n; i++ {
		p := fmt.Sprintf("/static/part%d.js", i)
		fmt.Fprintf(&tags, `<script src="%s"></script>`, p)
		routes[p] = js("console.log(1)")
	}
	tags.WriteString(`<script src="/static/jquery.min.js"></script>`)
	routes["/static/jquery.min.js"] = js("/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\n!function(a,b){}")
	routes["/"] = html(`<!doctype html><title>App</title>` + tags.String())
	return site(t, false, routes).URL
}

// Scripts another check already read whole through the GET cache cost nothing.
func TestFrontendSCAReusesCachedScripts(t *testing.T) {
	tg := targetFor(t, fscaBudgetSite(t, 5))
	ctx := context.Background()
	if _, err := tg.Probe.Get(ctx, tg.URL("/")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := tg.Probe.Get(ctx, tg.URL(fmt.Sprintf("/static/part%d.js", i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tg.Probe.Get(ctx, tg.URL("/static/jquery.min.js")); err != nil {
		t.Fatal(err)
	}
	before := tg.Probe.RequestsUsed()
	fs, err := FrontendSCA{OSV: fscaOSV(t)}.Run(ctx, tg)
	if err != nil {
		t.Fatal(err)
	}
	if used := tg.Probe.RequestsUsed() - before; used != 0 {
		t.Fatalf("frontend_sca made %d requests for scripts already in the cache", used)
	}
	requireKeys(t, fs, "vulnerable_js_library")
}

// With little budget left the check stops fetching without an error, leaves
// its reserve to the other checks, and still reports what it reached.
func TestFrontendSCAStopsCleanlyOnLowBudget(t *testing.T) {
	srv := fscaBudgetSite(t, 20)
	client := probe.New(probe.Options{
		AllowPrivateHosts: []string{"127.0.0.1"}, HostRPS: 1000, HostBurst: 100,
		BackoffBase: time.Millisecond, Timeout: 3 * time.Second, MaxRequests: fscaReserve + 6,
	})
	t.Cleanup(client.Close)
	tg, err := NewTarget(srv, client)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := FrontendSCA{OSV: fscaOSV(t)}.Run(context.Background(), tg)
	if err != nil {
		t.Fatalf("low budget must not fail the check: %v", err)
	}
	if len(fs) != 0 {
		t.Fatalf("jquery is past the budget, got %v", fs)
	}
	if left := client.Remaining(); left != fscaReserve {
		t.Fatalf("remaining %d, want the reserve %d", left, fscaReserve)
	}
	// once the budget is fully spent elsewhere, still no error
	for client.Remaining() > 0 {
		_, _ = client.Head(context.Background(), srv+"/")
	}
	if _, err := (FrontendSCA{OSV: fscaOSV(t)}).Run(context.Background(), tg); err != nil {
		t.Fatalf("spent budget must not fail the check: %v", err)
	}
}
