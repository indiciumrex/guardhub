package checks

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

func TestSourceMapsModule(t *testing.T) {
	srv := site(t, false, map[string]http.HandlerFunc{
		"/":                html(`<!doctype html><title>x</title><script src="/a.js"></script><script src="/static/b.js"></script>`),
		"/a.js":            text("x()\n//# sourceMappingURL=a.js.map\n"),
		"/a.js.map":        bin("application/json", []byte(mapWithSource)),
		"/static/b.js":     text("y()\n"),
		"/static/b.js.map": bin("application/json", bigMap(true)),
	})
	fs := run(t, SourceMaps{}, srv.URL)
	requireKeys(t, fs, "source_map_exposed", "source_map_exposed")
	for _, f := range fs {
		if f.CheckID != evidence.CheckSourceMaps {
			t.Fatalf("check id %q", f.CheckID)
		}
	}
	clean := site(t, true, map[string]http.HandlerFunc{
		"/":     html(spaShell),
		"/a.js": text("x()\n"),
	})
	requireKeys(t, run(t, SourceMaps{}, clean.URL))
}

func TestOwnershipReportsAMovedFindingOnce(t *testing.T) {
	legacy := evidence.Finding{CheckID: evidence.CheckExposedFiles, FindingKey: "source_map_exposed"}
	owner := evidence.Finding{CheckID: evidence.CheckSourceMaps, FindingKey: "source_map_exposed"}
	other := evidence.Finding{CheckID: evidence.CheckExposedFiles, FindingKey: "ds_store_exposed"}
	all := []evidence.Finding{legacy, owner, other}

	got := ApplyOwnership(all, map[string]bool{evidence.CheckSourceMaps: true, evidence.CheckExposedFiles: true})
	if len(got) != 2 || got[0].CheckID != owner.CheckID || got[1].FindingKey != other.FindingKey {
		t.Fatalf("owner completed: %+v", got)
	}
	// the owner is switched off (absent) or failed: the legacy finding stays
	if got := ApplyOwnership([]evidence.Finding{legacy, other}, map[string]bool{evidence.CheckExposedFiles: true}); len(got) != 2 {
		t.Fatalf("owner absent: %+v", got)
	}
	if len(all) != 3 || all[0].CheckID != legacy.CheckID {
		t.Fatal("the input slice was modified")
	}
}

const mapNamesOnly = `{"version":3,"sources":["src/app.ts"],"mappings":"AAAA"}`

func inlineJS(body, mapJSON string) string {
	return body + "\n//# sourceMappingURL=data:application/json;charset=utf-8;base64," +
		base64.StdEncoding.EncodeToString([]byte(mapJSON)) + "\n"
}

func TestSourceMapsDepth(t *testing.T) {
	srv := site(t, false, map[string]http.HandlerFunc{
		"/": html(`<!doctype html><title>x</title>
<link href="/s/app.css" rel="stylesheet"><link rel='stylesheet' href='/s/names.css'><link rel="stylesheet" href="/s/third.css">
<script src="/1.js"></script><script src="/2.js"></script><script src="/3.js"></script>
<script type="module" src="/4.js"></script><script src="/5.js"></script><script src="/6.js"></script>`),
		"/1.js":            text("a()\n"),
		"/2.js":            text("b()\n"),
		"/3.js":            text(inlineJS("c()", mapNamesOnly)),  // inline, file names only
		"/4.js":            text(inlineJS("d()", mapWithSource)), // inline with source: reported at the script
		"/5.js":            text("e()\n//# sourceMappingURL=5.js.map\n"),
		"/5.js.map":        bin("application/json", []byte(mapWithSource)), // 5th script: reported
		"/6.js":            text("f()\n//# sourceMappingURL=6.js.map\n"),
		"/6.js.map":        bin("application/json", []byte(mapWithSource)), // beyond sourceMapScripts
		"/s/app.css":       text("a{}\n/*# sourceMappingURL=app.css.map */\n"),
		"/s/app.css.map":   bin("application/json", []byte(mapWithSource)), // stylesheet map: reported
		"/s/names.css":     text("b{}\n/*# sourceMappingURL=names.css.map */\n"),
		"/s/names.css.map": bin("application/json", []byte(mapNamesOnly)),
		"/s/third.css":     text("c{}\n/*# sourceMappingURL=third.css.map */\n"),
		"/s/third.css.map": bin("application/json", []byte(mapWithSource)), // beyond sourceMapStyles
	})
	fs := run(t, SourceMaps{}, srv.URL)
	got := map[string]bool{}
	for _, f := range fs {
		got[f.Params["path"]] = true
	}
	for _, p := range []string{"/4.js", "/5.js.map", "/s/app.css.map"} {
		if !got[p] {
			t.Errorf("missing %s: %v", p, got)
		}
	}
	if len(fs) != 3 {
		t.Fatalf("want 3 findings, got %v", got)
	}
	// exposed_files keeps its original reach: three scripts, external maps only
	ef := run(t, ExposedFiles{}, srv.URL)
	for _, f := range ef {
		if f.FindingKey == "source_map_exposed" {
			t.Fatalf("exposed_files reported %s", f.Params["path"])
		}
	}
}

func TestInlineSourceMapCutOffByReadCap(t *testing.T) {
	big := strings.Repeat("x", 300)
	m := `{"version":3,"sources":["src/a.ts"],"sourcesContent":["` + strings.Repeat("const a = 1;", 40000) + `"],"mappings":"` + big + `"}`
	srv := site(t, false, map[string]http.HandlerFunc{
		"/":     html(`<!doctype html><script src="/a.js"></script>`),
		"/a.js": text(inlineJS("a()", m)),
	})
	fs := run(t, SourceMaps{}, srv.URL)
	if len(fs) != 1 || !strings.HasSuffix(fs[0].Params["source_count"], "+") {
		t.Fatalf("want one capped finding, got %+v", fs)
	}
	// a cut-off map whose sources were never read in full is not reported
	m2 := `{"version":3,"mappings":"` + strings.Repeat("A", 400000) + `","sources":["a.ts"],"sourcesContent":["x"]}`
	srv2 := site(t, false, map[string]http.HandlerFunc{
		"/":     html(`<!doctype html><script src="/a.js"></script>`),
		"/a.js": text(inlineJS("a()", m2)),
	})
	if fs := run(t, SourceMaps{}, srv2.URL); len(fs) != 0 {
		t.Fatalf("want none, got %+v", fs)
	}
}

// A bundled stylesheet past the 256 KiB page read still has its trailing map
// reference read, also when the map's name is not "<stylesheet>.map".
func TestSourceMapsLargeStylesheetReference(t *testing.T) {
	big := "a{}\n" + strings.Repeat("/* padding */ .x{color:red}\n", 13000) + "/*# sourceMappingURL=style.js.map*/\n"
	if len(big) < 300<<10 {
		t.Fatalf("fixture too small: %d", len(big))
	}
	srv := site(t, false, map[string]http.HandlerFunc{
		"/":                     html(`<!doctype html><title>x</title><link rel="stylesheet" href="/static/style.css">`),
		"/static/style.css":     text(big),
		"/static/style.js.map":  bin("application/json", []byte(mapWithSource)),
		"/static/style.css.map": http.NotFound,
	})
	fs := run(t, SourceMaps{}, srv.URL)
	if len(fs) != 1 || fs[0].Params["path"] != "/static/style.js.map" {
		t.Fatalf("want one finding for /static/style.js.map, got %v", fs)
	}
}
