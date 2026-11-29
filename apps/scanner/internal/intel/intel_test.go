package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

var fixedNow = time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

// kevFixture builds a KEV-shaped test catalogue with n entries (CVE-2020-1000…).
func kevFixture(n int) string {
	type v struct {
		CVEID      string `json:"cveID"`
		Vendor     string `json:"vendorProject"`
		Product    string `json:"product"`
		Name       string `json:"vulnerabilityName"`
		DateAdded  string `json:"dateAdded"`
		DueDate    string `json:"dueDate"`
		Ransomware string `json:"knownRansomwareCampaignUse"`
	}
	vulns := make([]v, 0, n+1)
	for i := 0; i < n; i++ {
		vulns = append(vulns, v{fmt.Sprintf("CVE-2020-%d", 1000+i), "Vendor", "Product", "Test vuln", "2021-11-03", "2021-11-17", "Unknown"})
	}
	vulns[0].Ransomware = "Known"
	vulns = append(vulns, v{CVEID: "not-a-cve"})
	b, _ := json.Marshal(map[string]any{
		"title": "test", "catalogVersion": "2026.11.28", "dateReleased": "2026-11-28T15:00:00.000Z",
		"count": len(vulns), "vulnerabilities": vulns,
	})
	return string(b)
}

func newTestRefresher(t *testing.T, h http.Handler) (*Refresher, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	r := &Refresher{
		RDB:          redis.NewClient(&redis.Options{Addr: mr.Addr()}),
		HTTP:         srv.Client(),
		KEVURL:       srv.URL + "/kev.json",
		KEVMirrorURL: srv.URL + "/mirror/kev.json",
		EPSSURL:      srv.URL + "/epss",
		EPSSPause:    time.Millisecond,
		Now:          func() time.Time { return fixedNow },
	}
	return r, mr
}

func TestRefreshKEVStoresCompactMap(t *testing.T) {
	var ua string
	r, mr := newTestRefresher(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ua = req.Header.Get("User-Agent")
		_, _ = w.Write([]byte(kevFixture(150)))
	}))
	n, err := r.RefreshKEV(context.Background())
	if err != nil || n != 150 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if ua != UserAgent {
		t.Fatalf("user agent %q", ua)
	}
	raw, err := mr.Get(KeyKEV)
	if err != nil {
		t.Fatal(err)
	}
	var got KEVData
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatal(err)
	}
	if got.CatalogVersion != "2026.11.28" || got.FetchedAt != "2026-11-29T10:00:00Z" || got.Count != 150 {
		t.Fatalf("meta %+v", got)
	}
	e := got.Vulns["CVE-2020-1000"]
	if !e.Ransomware || e.DateAdded != "2021-11-03" || e.DueDate != "2021-11-17" || e.Vendor != "Vendor" {
		t.Fatalf("entry %+v", e)
	}
	if got.Vulns["CVE-2020-1001"].Ransomware {
		t.Fatal("Unknown must not mean ransomware")
	}
	if ttl := mr.TTL(KeyKEV); ttl != KeyTTL {
		t.Fatalf("ttl %v", ttl)
	}
}

func TestRefreshKEVFallsBackToCISAMirror(t *testing.T) {
	var paths []string
	r, mr := newTestRefresher(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		paths = append(paths, req.URL.Path)
		if req.URL.Path == "/kev.json" {
			w.WriteHeader(http.StatusForbidden) // www.cisa.gov's CDN refusing a hosting range
			return
		}
		_, _ = w.Write([]byte(kevFixture(150)))
	}))
	n, err := r.RefreshKEV(context.Background())
	if err != nil || n != 150 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if strings.Join(paths, " ") != "/kev.json /mirror/kev.json" {
		t.Fatalf("paths %v", paths)
	}
	raw, _ := mr.Get(KeyKEV)
	var got KEVData
	if err := json.Unmarshal([]byte(raw), &got); err != nil || got.Source != "cisa-github-mirror" {
		t.Fatalf("source %q err %v", got.Source, err)
	}
}

func TestRefreshKEVRejectsBadFeeds(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"status":    func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) },
		"not json":  func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) },
		"no meta":   func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"vulnerabilities":[]}`)) },
		"truncated": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(kevFixture(5))) },
		"too large": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"x":"`))
			_, _ = w.Write([]byte(strings.Repeat("a", MaxKEVBytes)))
			_, _ = w.Write([]byte(`"}`))
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			r, mr := newTestRefresher(t, h)
			_ = mr.Set(KeyKEV, `{"previous":true}`)
			if _, err := r.RefreshKEV(context.Background()); err == nil {
				t.Fatal("bad feed accepted")
			}
			if v, _ := mr.Get(KeyKEV); v != `{"previous":true}` {
				t.Fatalf("previous data replaced: %q", v)
			}
		})
	}
}

func TestRefreshEPSSBatchesTrackedCVEs(t *testing.T) {
	var mu sync.Mutex
	var queries []string
	r, mr := newTestRefresher(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		cves := strings.Split(req.URL.Query().Get("cve"), ",")
		mu.Lock()
		queries = append(queries, req.URL.RawQuery)
		mu.Unlock()
		if len(cves) > EPSSBatch {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		data := make([]map[string]string, 0, len(cves))
		for _, c := range cves {
			data = append(data, map[string]string{"cve": c, "epss": "0.97", "percentile": "0.995", "date": "2026-11-28"})
		}
		data = append(data, map[string]string{"cve": "CVE-1999-0001", "epss": "0.5", "percentile": "0.5"}) // not asked
		b, _ := json.Marshal(map[string]any{"status": "OK", "data": data})
		_, _ = w.Write(b)
	}))
	for i := 0; i < 150; i++ {
		_, _ = mr.SAdd(KeyCVEs, fmt.Sprintf("CVE-2021-%d", 10000+i))
	}
	_, _ = mr.SAdd(KeyCVEs, "garbage", "CVE-21-1")
	n, err := r.RefreshEPSS(context.Background())
	if err != nil || n != 150 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if len(queries) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(queries))
	}
	for _, q := range queries {
		if strings.Contains(q, "garbage") {
			t.Fatalf("invalid id sent: %s", q)
		}
	}
	raw, _ := mr.Get(KeyEPSS)
	var got EPSSData
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatal(err)
	}
	s := got.Scores["CVE-2021-10000"]
	if s.EPSS != 0.97 || s.Percentile != 0.995 || s.Date != "2026-11-28" || got.FetchedAt != "2026-11-29T10:00:00Z" {
		t.Fatalf("score %+v / %s", s, got.FetchedAt)
	}
	if _, ok := got.Scores["CVE-1999-0001"]; ok {
		t.Fatal("unasked CVE stored")
	}
	if ttl := mr.TTL(KeyEPSS); ttl != KeyTTL {
		t.Fatalf("ttl %v", ttl)
	}
}

func TestRefreshEPSSFailureKeepsPrevious(t *testing.T) {
	r, mr := newTestRefresher(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"OK","data":[{"cve":"CVE-2021-44228","epss":"1.7","percentile":"1"}]}`))
	}))
	_, _ = mr.SAdd(KeyCVEs, "CVE-2021-44228")
	_ = mr.Set(KeyEPSS, "old")
	if _, err := r.RefreshEPSS(context.Background()); err == nil {
		t.Fatal("out-of-range score accepted")
	}
	if v, _ := mr.Get(KeyEPSS); v != "old" {
		t.Fatalf("previous replaced: %q", v)
	}
}

func TestRefreshEPSSNoTrackedCVEsMakesNoRequest(t *testing.T) {
	called := false
	r, mr := newTestRefresher(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	if n, err := r.RefreshEPSS(context.Background()); err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if called {
		t.Fatal("no CVEs must mean no request")
	}
	if !mr.Exists(KeyEPSS) {
		t.Fatal("an empty fresh map should still be stored")
	}
}

func TestRunRefreshesAndStops(t *testing.T) {
	r, mr := newTestRefresher(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "kev.json") {
			_, _ = w.Write([]byte(kevFixture(120)))
			return
		}
		_, _ = w.Write([]byte(`{"status":"OK","data":[]}`))
	}))
	r.StartDelay = time.Millisecond
	r.Interval = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for (!mr.Exists(KeyKEV) || !mr.Exists(KeyEPSS)) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop")
	}
	if !mr.Exists(KeyKEV) || !mr.Exists(KeyEPSS) {
		t.Fatal("Run did not refresh")
	}
}

func TestJitterBounds(t *testing.T) {
	for i := 0; i < 200; i++ {
		d := jitter(10 * time.Hour)
		if d < 9*time.Hour || d > 11*time.Hour {
			t.Fatalf("jitter %v", d)
		}
	}
}

func TestValidCVE(t *testing.T) {
	for s, want := range map[string]bool{"CVE-2021-44228": true, "CVE-2024-1234567": true, "cve-2021-44228": false, "CVE-2021-1": false, "x": false} {
		if ValidCVE(s) != want {
			t.Errorf("%s", s)
		}
	}
}
