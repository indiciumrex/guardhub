package checks

import (
	"net/http"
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
