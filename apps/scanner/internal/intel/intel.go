// Package intel keeps two public threat-intelligence feeds in Redis for the
// API (GUARDHUB_STANDARDS §18): the CISA Known Exploited Vulnerabilities
// catalogue (KEV) and FIRST EPSS exploit-prediction scores.
//
// The API is air-gapped (its only way out is the GitHub egress proxy), so the
// scanner, which has internet egress by design, fetches the feeds and the API
// only reads the Redis keys below.
//
// What leaves GuardHub: the KEV download is a plain GET of the public
// catalogue (nothing is sent). The EPSS query carries only CVE identifiers
// (public ids such as CVE-2021-44228) taken from gh:intel:cves; never a
// customer name, target, URL, project, finding or any other customer data.
// The User-Agent is the generic "GuardHub-intel".
//
// Redis keys (JSON strings, TTL KeyTTL so stale data expires instead of
// lying):
//
//	gh:intel:kev  {"catalog_version","date_released","fetched_at","count",
//	               "vulns":{"CVE-…":{"date_added","due_date","ransomware",
//	               "vendor","product","name"}}}
//	gh:intel:epss {"fetched_at","count","scores":{"CVE-…":{"epss",
//	               "percentile","date"}}}
//	gh:intel:cves SET of CVE ids GuardHub has seen in findings (the API adds)
package intel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// Feed endpoints. They are fixed: only tests override them (Refresher fields).
const (
	KEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL = "https://api.first.org/data/v1/epss"
	// KEVMirrorURL is CISA's own copy of the same catalogue (github.com/cisagov/kev-data), used
	// when www.cisa.gov refuses the request: its CDN answers 403 to some hosting ranges.
	KEVMirrorURL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
)

// Redis keys and limits.
const (
	KeyKEV  = "gh:intel:kev"
	KeyEPSS = "gh:intel:epss"
	KeyCVEs = "gh:intel:cves"
	KeyTTL  = 7 * 24 * time.Hour

	UserAgent = "GuardHub-intel"

	DefaultInterval   = 12 * time.Hour
	DefaultStartDelay = 2 * time.Minute
	MaxKEVBytes       = 10 << 20 // the catalogue is ~1.5 MB today
	MaxEPSSBytes      = 1 << 20  // one page of ≤100 scores
	EPSSBatch         = 100      // FIRST: up to 100 CVEs per request
	MaxTrackedCVEs    = 5000     // hard cap on one refresh (50 requests)
	minKEVEntries     = 100      // a real catalogue has >1000; fewer = broken feed
	requestTimeout    = 60 * time.Second
	defaultEPSSPause  = 1500 * time.Millisecond // polite: well below FIRST's limits
	minBackoff        = 5 * time.Minute
)

var cveRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)

// ValidCVE reports whether s is a canonical CVE id.
func ValidCVE(s string) bool { return cveRe.MatchString(s) }

// KEVEntry is one catalogue entry as stored in Redis.
type KEVEntry struct {
	DateAdded  string `json:"date_added"`
	DueDate    string `json:"due_date"`
	Ransomware bool   `json:"ransomware"`
	Vendor     string `json:"vendor"`
	Product    string `json:"product"`
	Name       string `json:"name"`
}

// KEVData is the JSON stored under KeyKEV.
type KEVData struct {
	CatalogVersion string              `json:"catalog_version"`
	DateReleased   string              `json:"date_released"`
	FetchedAt      string              `json:"fetched_at"`
	Count          int                 `json:"count"`
	Source         string              `json:"source"` // "cisa" or "cisa-github-mirror"
	Vulns          map[string]KEVEntry `json:"vulns"`
}

// EPSSScore is one CVE's score as stored in Redis.
type EPSSScore struct {
	EPSS       float64 `json:"epss"`
	Percentile float64 `json:"percentile"`
	Date       string  `json:"date"`
}

// EPSSData is the JSON stored under KeyEPSS.
type EPSSData struct {
	FetchedAt string               `json:"fetched_at"`
	Count     int                  `json:"count"`
	Scores    map[string]EPSSScore `json:"scores"`
}

// Refresher downloads the feeds into Redis on a schedule.
type Refresher struct {
	RDB        *redis.Client
	HTTP       *http.Client // nil = http.DefaultClient (production passes the guarded egress transport)
	Interval   time.Duration
	StartDelay time.Duration
	Logger     *slog.Logger
	Now        func() time.Time

	// Test-only overrides (empty/zero = production values).
	KEVURL       string
	KEVMirrorURL string
	EPSSURL      string
	EPSSPause    time.Duration
}

func (r *Refresher) log() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.Default()
}

func (r *Refresher) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *Refresher) client() *http.Client {
	if r.HTTP != nil {
		return r.HTTP
	}
	return http.DefaultClient
}

// Run refreshes after StartDelay and then every Interval (±10 % jitter);
// after a failure it retries with exponential backoff (5 min … Interval).
func (r *Refresher) Run(ctx context.Context) {
	interval := r.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	wait := r.StartDelay
	backoff := minBackoff
	for {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		if err := r.RefreshOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			r.log().Warn("threat intel refresh failed", "err", err, "retry_in", backoff.String())
			wait = backoff
			backoff = min(backoff*2, interval)
			continue
		}
		backoff = minBackoff
		wait = jitter(interval)
	}
}

// jitter spreads d by ±10 % so several scanners do not refresh in lockstep.
func jitter(d time.Duration) time.Duration {
	span := int64(d) / 5
	if span <= 0 {
		return d
	}
	return d - time.Duration(span/2) + time.Duration(rand.Int64N(span)) //nolint:gosec // scheduling jitter, not security
}

// RefreshOnce refreshes both feeds. A KEV failure does not stop the EPSS
// refresh; the errors are joined. Existing keys are only replaced by good data.
func (r *Refresher) RefreshOnce(ctx context.Context) error {
	var errs []error
	if n, err := r.RefreshKEV(ctx); err != nil {
		errs = append(errs, fmt.Errorf("kev: %w", err))
	} else {
		r.log().Info("threat intel: KEV refreshed", "entries", n)
	}
	if n, err := r.RefreshEPSS(ctx); err != nil {
		errs = append(errs, fmt.Errorf("epss: %w", err))
	} else {
		r.log().Info("threat intel: EPSS refreshed", "scores", n)
	}
	return errors.Join(errs...)
}

// get performs one bounded GET and returns at most limit bytes of body.
func (r *Refresher) get(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := r.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("response larger than %d bytes", limit)
	}
	return body, nil
}

type kevFeed struct {
	CatalogVersion  string `json:"catalogVersion"`
	DateReleased    string `json:"dateReleased"`
	Vulnerabilities []struct {
		CVEID         string `json:"cveID"`
		VendorProject string `json:"vendorProject"`
		Product       string `json:"product"`
		Name          string `json:"vulnerabilityName"`
		DateAdded     string `json:"dateAdded"`
		DueDate       string `json:"dueDate"`
		Ransomware    string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}

// ParseKEV validates the CISA catalogue and converts it to the stored shape.
func ParseKEV(body []byte, fetchedAt time.Time) (KEVData, error) {
	var feed kevFeed
	if err := json.Unmarshal(body, &feed); err != nil {
		return KEVData{}, fmt.Errorf("invalid JSON: %w", err)
	}
	if feed.CatalogVersion == "" || feed.DateReleased == "" {
		return KEVData{}, errors.New("missing catalogVersion/dateReleased")
	}
	out := KEVData{
		CatalogVersion: clip(feed.CatalogVersion, 64),
		DateReleased:   clip(feed.DateReleased, 64),
		FetchedAt:      fetchedAt.UTC().Format(time.RFC3339),
		Vulns:          make(map[string]KEVEntry, len(feed.Vulnerabilities)),
	}
	for _, v := range feed.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if !ValidCVE(id) {
			continue
		}
		out.Vulns[id] = KEVEntry{
			DateAdded:  clip(v.DateAdded, 32),
			DueDate:    clip(v.DueDate, 32),
			Ransomware: strings.EqualFold(strings.TrimSpace(v.Ransomware), "Known"),
			Vendor:     clip(v.VendorProject, 120),
			Product:    clip(v.Product, 120),
			Name:       clip(v.Name, 200),
		}
	}
	out.Count = len(out.Vulns)
	if out.Count < minKEVEntries {
		return KEVData{}, fmt.Errorf("only %d valid entries: refusing a truncated catalogue", out.Count)
	}
	return out, nil
}

// RefreshKEV downloads the catalogue and stores it under KeyKEV. It tries www.cisa.gov first and
// CISA's GitHub mirror second; the same validation applies to both, so a bad mirror copy never
// replaces good data.
func (r *Refresher) RefreshKEV(ctx context.Context) (int, error) {
	primary, mirror := r.KEVURL, r.KEVMirrorURL
	if primary == "" {
		primary = KEVURL
	}
	if mirror == "" {
		mirror = KEVMirrorURL
	}
	data, err := r.fetchKEV(ctx, primary)
	data.Source = "cisa"
	if err != nil {
		var merr error
		data, merr = r.fetchKEV(ctx, mirror)
		if merr != nil {
			return 0, fmt.Errorf("cisa: %w; mirror: %w", err, merr)
		}
		data.Source = "cisa-github-mirror"
		r.log().Info("threat intel: KEV from CISA's GitHub mirror", "primary_err", err.Error())
	}
	b, err := json.Marshal(data)
	if err != nil {
		return 0, err
	}
	if err := r.RDB.Set(ctx, KeyKEV, b, KeyTTL).Err(); err != nil {
		return 0, err
	}
	return data.Count, nil
}

func (r *Refresher) fetchKEV(ctx context.Context, u string) (KEVData, error) {
	body, err := r.get(ctx, u, MaxKEVBytes)
	if err != nil {
		return KEVData{}, err
	}
	return ParseKEV(body, r.now())
}

type epssPage struct {
	Status string `json:"status"`
	Data   []struct {
		CVE        string `json:"cve"`
		EPSS       string `json:"epss"`
		Percentile string `json:"percentile"`
		Date       string `json:"date"`
	} `json:"data"`
}

// TrackedCVEs reads gh:intel:cves, keeps the valid ids, sorts and caps them.
func (r *Refresher) TrackedCVEs(ctx context.Context) ([]string, error) {
	raw, err := r.RDB.SMembers(ctx, KeyCVEs).Result()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(raw))
	for _, c := range raw {
		c = strings.ToUpper(strings.TrimSpace(c))
		if ValidCVE(c) {
			out = append(out, c)
		}
	}
	sort.Strings(out)
	if len(out) > MaxTrackedCVEs {
		r.log().Warn("threat intel: too many tracked CVEs, scoring the first ones", "tracked", len(out), "cap", MaxTrackedCVEs)
		out = out[:MaxTrackedCVEs]
	}
	return out, nil
}

// RefreshEPSS scores the tracked CVEs and stores them under KeyEPSS. Any
// failed request aborts the refresh so a partial result never replaces the
// previous one. With no tracked CVEs it stores an empty (but fresh) map.
func (r *Refresher) RefreshEPSS(ctx context.Context) (int, error) {
	cves, err := r.TrackedCVEs(ctx)
	if err != nil {
		return 0, err
	}
	base := r.EPSSURL
	if base == "" {
		base = EPSSURL
	}
	pause := r.EPSSPause
	if pause == 0 {
		pause = defaultEPSSPause
	}
	scores := make(map[string]EPSSScore, len(cves))
	for i := 0; i < len(cves); i += EPSSBatch {
		if i > 0 {
			t := time.NewTimer(pause)
			select {
			case <-ctx.Done():
				t.Stop()
				return 0, ctx.Err()
			case <-t.C:
			}
		}
		batch := cves[i:min(i+EPSSBatch, len(cves))]
		q := url.Values{}
		q.Set("cve", strings.Join(batch, ","))
		body, err := r.get(ctx, base+"?"+q.Encode(), MaxEPSSBytes)
		if err != nil {
			return 0, err
		}
		if err := parseEPSSPage(body, batch, scores); err != nil {
			return 0, err
		}
	}
	data := EPSSData{FetchedAt: r.now().Format(time.RFC3339), Count: len(scores), Scores: scores}
	b, err := json.Marshal(data)
	if err != nil {
		return 0, err
	}
	if err := r.RDB.Set(ctx, KeyEPSS, b, KeyTTL).Err(); err != nil {
		return 0, err
	}
	return data.Count, nil
}

// parseEPSSPage validates one FIRST response and adds the scores of the
// requested CVEs (anything else in the reply is ignored).
func parseEPSSPage(body []byte, asked []string, into map[string]EPSSScore) error {
	var page epssPage
	if err := json.Unmarshal(body, &page); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if page.Status != "OK" {
		return fmt.Errorf("status %q", clip(page.Status, 40))
	}
	want := make(map[string]bool, len(asked))
	for _, c := range asked {
		want[c] = true
	}
	for _, d := range page.Data {
		id := strings.ToUpper(strings.TrimSpace(d.CVE))
		if !want[id] {
			continue
		}
		e, err1 := strconv.ParseFloat(d.EPSS, 64)
		p, err2 := strconv.ParseFloat(d.Percentile, 64)
		if err1 != nil || err2 != nil || e < 0 || e > 1 || p < 0 || p > 1 {
			return fmt.Errorf("invalid score for %s", id)
		}
		into[id] = EPSSScore{EPSS: e, Percentile: p, Date: clip(d.Date, 32)}
	}
	return nil
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "")
	}
	return s
}
