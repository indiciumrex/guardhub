package activescan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strings"
	"time"

	htmlx "golang.org/x/net/html"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

// Env is what every active check gets: the fenced client and discovery's
// results.
type Env struct {
	Client *active.Client
	Origin *url.URL
	Points []Point
	Pages  []Page
	Collab active.Collaborator // nil: SSRF is not run
	// OOBWait is how long SSRF waits for a collaborator hit (default 5s).
	OOBWait time.Duration
	// SessionA/SessionB: two consented test accounts (nil: IDOR is not run).
	SessionA, SessionB *active.Session
	// CredsA: account A's own login (username + password), for the auth check's
	// POST lane. Unset: active_auth is not run.
	CredsA active.Credentials
	// Start: the start URLs discovery began with (the origin's "/" first);
	// IDOR's own discovery as account A uses them too.
	Start []*url.URL
}

// Check is one active check.
type Check interface {
	ID() string
	Run(ctx context.Context, env Env) ([]evidence.Finding, error)
}

// All returns the active checks in run order.
func All() []Check {
	// Proven checks first, newer ones after: the scan's request budget is shared,
	// so a newly added check can never starve one that already meets Gate M.
	return []Check{XSS{}, SQLi{}, Redirect{}, CORS{}, SSRF{}, IDOR{}, Traversal{}, CmdI{}, SSTI{}, CRLF{}, GraphQL{}, Auth{}, Forms{}}
}

// IsFatal reports whether err ends the whole active scan.
func IsFatal(err error) bool {
	return errors.Is(err, active.ErrKilled) || errors.Is(err, active.ErrBreaker) || errors.Is(err, active.ErrBudget)
}

func payload(id string) active.Payload {
	p, ok := active.PayloadByID(id)
	if !ok {
		panic("activescan: missing catalogue payload " + id)
	}
	return p
}

// endsCheck reports whether err ends the running check: a fatal stop, or
// the check's own request budget is spent (the scan goes on with the next).
func endsCheck(err error) bool {
	return IsFatal(err) || errors.Is(err, active.ErrModuleBudget)
}

// send wraps Client.Send: an error that does not end the check (one request
// refused or failed) returns nil, nil so the check moves on.
func send(ctx context.Context, c *active.Client, r active.Request) (*active.Response, error) {
	resp, err := c.Send(ctx, r)
	if err != nil && endsCheck(err) {
		return nil, err
	}
	return resp, nil
}

// send for a check: as consented account A when the customer gave one (discovery found the
// points logged in, so they must be tested logged in too: anonymously they only redirect to
// the login page), anonymous otherwise. IDOR sends its anonymous and account-B requests itself.
func (e Env) send(ctx context.Context, r active.Request) (*active.Response, error) {
	return send(ctx, e.Client, active.AsSession(r, e.SessionA))
}

// ---- reflected XSS ----

// XSS: an inert marker element or attribute that the browser's HTML parser
// would build from the reflected parameter (checked with the same parser).
type XSS struct{}

// ID implements Check.
func (XSS) ID() string { return evidence.CheckActiveXss }

// Run implements Check.
func (c XSS) Run(ctx context.Context, env Env) ([]evidence.Finding, error) {
	var out []evidence.Finding
	for _, pt := range env.Points {
		// The raw-text and unquoted-attribute markers each cost a request only where an
		// earlier marker came back in the one place they can succeed (both can only work there):
		// rawText = '<ghx7' came back unencoded yet built no element (a comment, script,
		// textarea, title or style); unquoted = a marker came back as an unquoted attribute value.
		rawText, unquoted := false, false
		for _, pid := range []string{"xss.marker.tag", "xss.marker.attr", "xss.marker.attr1", "xss.marker.unq", "xss.marker.rawtext"} {
			if (pid == "xss.marker.rawtext" && !rawText) || (pid == "xss.marker.unq" && !unquoted) {
				continue
			}
			resp, err := env.send(ctx, active.Probe(c.ID(), pt.URL, pt.Param, payload(pid)))
			if err != nil {
				return out, err
			}
			if resp == nil || !isHTML(resp) {
				continue
			}
			if unquotedMarker.Match(resp.Body) {
				unquoted = true
			}
			if bytes.Contains(resp.Body, []byte("<ghx7 data-gh=1>")) {
				rawText = true
			}
			ctxName := parsedMarker(resp.Body)
			if ctxName == "" {
				continue
			}
			out = append(out, evidence.New(c.ID(), "reflected_xss",
				map[string]string{"path": pt.URL.Path, "param": pt.Param, "context": ctxName},
				evidence.KindHttpResponse, pt.URL.Scheme+"://"+pt.URL.Host+pt.URL.Path+"?"+pt.Param,
				fmt.Sprintf("GET %s with %s=<marker %s> -> HTTP %d; the HTML parser builds the marker (%s): '<', '>' and '\"' are not encoded",
					pt.URL.Path, pt.Param, pid, resp.Status, ctxName)))
			break
		}
	}
	return out, nil
}

// unquotedMarker: a marker written as (part of) an unquoted attribute value.
var unquotedMarker = regexp.MustCompile("=[ \\t]*[^ \\t\\r\\n\"'=<>`]*gh7[a-z]")

// parsedMarker returns "element" or "attribute" when the page parses into
// the marker element <ghx7 data-gh=1> or an element with data-gh7a="1".
func parsedMarker(body []byte) string {
	z := htmlx.NewTokenizer(bytes.NewReader(body))
	for {
		tt := z.Next()
		if tt == htmlx.ErrorToken {
			return ""
		}
		if tt != htmlx.StartTagToken && tt != htmlx.SelfClosingTagToken {
			continue
		}
		tok := z.Token()
		for _, a := range tok.Attr {
			if tok.Data == "ghx7" && a.Key == "data-gh" && a.Val == "1" {
				return "element"
			}
			if a.Key == "data-gh7a" && a.Val == "1" {
				return "attribute"
			}
		}
	}
}

// ---- SQL injection ----

// SQLi: error-based (a quote causes a database error its harmless doubled
// form does not) or boolean-based (a true condition answers like itself
// twice and unlike the false one). Read-only payloads; no delays.
type SQLi struct{}

// ID implements Check.
func (SQLi) ID() string { return evidence.CheckActiveSqli }

var sqlErrorRe = regexp.MustCompile(`(?i)(you have an error in your sql syntax|warning: mysqli?_|mysql_fetch|SQLSTATE\[|SQLITE_ERROR|sqlite3?\.OperationalError|unrecognized token:|near "[^"]*": syntax error|unterminated quoted string at or near|pg_query\(\)|syntax error at or near|ORA-0\d{4}|unclosed quotation mark|incorrect syntax near|quoted string not properly terminated|SequelizeDatabaseError)`)

// Run implements Check.
func (c SQLi) Run(ctx context.Context, env Env) ([]evidence.Finding, error) {
	var out []evidence.Finding
	for _, pt := range env.Points {
		tech, why, err := c.point(ctx, env, pt)
		if err != nil {
			return out, err
		}
		if tech == "" {
			continue
		}
		out = append(out, evidence.New(c.ID(), "sql_injection",
			map[string]string{"path": pt.URL.Path, "param": pt.Param, "technique": tech},
			evidence.KindHttpResponse, pt.URL.Scheme+"://"+pt.URL.Host+pt.URL.Path+"?"+pt.Param, why))
	}
	return out, nil
}

func (c SQLi) point(ctx context.Context, env Env, pt Point) (string, string, error) {
	base, err := env.send(ctx, active.Baseline(c.ID(), pt.URL))
	if err != nil || base == nil {
		return "", "", err
	}
	q := payload("sqli.quote")
	r, err := env.send(ctx, active.Probe(c.ID(), pt.URL, pt.Param, q))
	if err != nil || r == nil {
		return "", "", err
	}
	if tech, why, err := c.errorBased(ctx, env, pt, base, q, r); tech != "" || err != nil {
		return tech, why, err
	}
	// A double-quoted string is only plausible for a value that is not a number. There the
	// double quote is asked too (one request); its control only when it shows a database
	// error, and the double-quoted boolean pair below only when " answered unlike '
	// (cost filters: a string in double quotes breaks on " and not on ').
	dqDiffers := false
	if !numericValue(pt) {
		dq := payload("sqli.dquote")
		d, err := env.send(ctx, active.Probe(c.ID(), pt.URL, pt.Param, dq))
		if err != nil || d == nil {
			return "", "", err
		}
		if tech, why, err := c.errorBased(ctx, env, pt, base, dq, d); tech != "" || err != nil {
			return tech, why, err
		}
		// a page that writes the value back (often encoded: &quot; and &#39; differ) is
		// compared on status alone; the words only where neither answer echoes it
		echoes := bytes.Count(d.Body, []byte("gh")) > bytes.Count(base.Body, []byte("gh"))
		dqDiffers = d.Status != r.Status || (!echoes && !similar(d.Body, r.Body, []string{q.Value, dq.Value}))
	}
	// The conditions follow the parameter's own value ("3 AND 7=7" for a page linked with 3),
	// so the true condition keeps the page's row; active.Probe fills it in (anchor.go).
	for _, pid := range []string{"sqli.bool.orig", "sqli.bool.num.orig", "sqli.bool.dq.orig"} {
		if pid == "sqli.bool.dq.orig" && !dqDiffers {
			continue
		}
		p := payload(pid)
		tr, fr := active.Probe(c.ID(), pt.URL, pt.Param, p), active.ControlProbe(c.ID(), pt.URL, pt.Param, p)
		t1, err := env.send(ctx, tr)
		if err != nil || t1 == nil {
			return "", "", err
		}
		f, err := env.send(ctx, fr)
		if err != nil || f == nil {
			return "", "", err
		}
		strip := []string{tr.Sent(), fr.Sent()}
		// round 1: no difference at all, or a true condition that breaks the page, ends it cheaply
		if t1.Status != 200 || (t1.Status == f.Status && similar(t1.Body, f.Body, strip)) {
			continue
		}
		rounds := []boolRound{{base: base, t: t1, f: f}}
		// rounds 2 and 3, each with a FRESH baseline taken right before its pair: a page whose
		// content changes on its own (news, rotating blocks) shows that change between
		// baselines and between equal conditions, never only between true and false
		for len(rounds) < boolRounds {
			b, err := env.send(ctx, active.Baseline(c.ID(), pt.URL))
			if err != nil || b == nil {
				return "", "", err
			}
			t, err := env.send(ctx, tr)
			if err != nil || t == nil {
				return "", "", err
			}
			ff, err := env.send(ctx, fr)
			if err != nil || ff == nil {
				return "", "", err
			}
			rounds = append(rounds, boolRound{base: b, t: t, f: ff})
			if !booleanHolds(rounds, strip) {
				break // the cheap exit: round 2 already shows noise, round 3 is not sent
			}
		}
		if len(rounds) == boolRounds && booleanHolds(rounds, strip) {
			return "boolean", fmt.Sprintf("GET %s: %s=%s (true: HTTP %d, %d bytes, like the original) and %s (false: HTTP %d, %d bytes) answer differently in %d rounds, each after a fresh baseline; the difference is the same content every time and far larger than the page's own change",
				pt.URL.Path, pt.Param, tr.Sent(), t1.Status, len(t1.Body), fr.Sent(), f.Status, len(f.Body), boolRounds), nil
		}
	}
	return "", "", nil
}

// errorBased: r (the answer to quote payload q) shows a database error that
// neither the original page nor the same-length harmless control shows.
func (c SQLi) errorBased(ctx context.Context, env Env, pt Point, base *active.Response, q active.Payload, r *active.Response) (string, string, error) {
	m := sqlErrorRe.Find(r.Body)
	if m == nil || sqlErrorRe.Match(base.Body) {
		return "", "", nil
	}
	ctl, err := env.send(ctx, active.ControlProbe(c.ID(), pt.URL, pt.Param, q))
	if err != nil {
		return "", "", err
	}
	if ctl == nil || sqlErrorRe.Match(ctl.Body) {
		return "", "", nil
	}
	return "error", fmt.Sprintf("GET %s with %s=%s -> HTTP %d with a database error (%q); the same-length harmless value %s -> HTTP %d without it",
		pt.URL.Path, pt.Param, q.Value, r.Status, evidence.Truncate(string(m), 80), q.Control, ctl.Status), nil
}

var wordRe = regexp.MustCompile(`[A-Za-z0-9]+`)

// wordSet is a body's set of words after removing the given strings (and their HTML- and
// URL-encoded forms): what a page echoes back of the probe never counts as a difference.
func wordSet(x []byte, strip []string) map[string]bool {
	s := string(x)
	for _, v := range strip {
		for _, form := range []string{v, html.EscapeString(v), url.QueryEscape(v), strings.ReplaceAll(html.EscapeString(v), "&#39;", "&#x27;")} {
			if form != "" {
				s = strings.ReplaceAll(s, form, " ")
			}
		}
	}
	set := map[string]bool{}
	for _, w := range wordRe.FindAllString(s, -1) {
		set[w] = true
	}
	return set
}

// similar compares two bodies as word sets (wordSet): Jaccard >= 0.95.
func similar(a, b []byte, strip []string) bool {
	return distance(wordSet(a, strip), wordSet(b, strip)) <= boolMinDistance
}

// boolRounds: a boolean finding needs this many (fresh baseline, true, false) rounds that agree.
const boolRounds = 3

// boolRound is one fresh baseline (the page's own value) and the true and false answers sent
// right after it.
type boolRound struct{ base, t, f *active.Response }

// booleanHolds: across every round, the true condition answers like the fresh baseline and the
// false one answers otherwise, and that difference is a row, not the page's own change:
//   - status: baselines and true answers share one status, false answers all another (a page that
//     says 200 "found" and 404 "missing");
//   - content (same status): the true/false distance is at least boolNoiseFactor times the
//     largest distance between answers that should be equal (baseline/baseline, true/true,
//     false/false, true/its baseline), and most of the difference is the same words every time:
//     words every baseline and true answer show and no false answer does, or the reverse.
func booleanHolds(rounds []boolRound, strip []string) bool {
	ts, fs, bs := rounds[0].t.Status, rounds[0].f.Status, rounds[0].base.Status
	if ts != bs {
		return false
	}
	for _, r := range rounds {
		if r.base.Status != bs || r.t.Status != ts || r.f.Status != fs {
			return false
		}
	}
	var trueLike, falses []map[string]bool
	for _, r := range rounds {
		trueLike = append(trueLike, wordSet(r.base.Body, strip), wordSet(r.t.Body, strip))
		falses = append(falses, wordSet(r.f.Body, strip))
	}
	noise := 0.0
	for _, group := range [][]map[string]bool{trueLike, falses} {
		for i := range group {
			for j := i + 1; j < len(group); j++ {
				noise = max(noise, distance(group[i], group[j]))
			}
		}
	}
	signal := 1.0
	diff := map[string]bool{}
	for i := range rounds {
		t, f := trueLike[2*i+1], falses[i]
		signal = min(signal, distance(t, f))
		for w := range t {
			if !f[w] {
				diff[w] = true
			}
		}
		for w := range f {
			if !t[w] {
				diff[w] = true
			}
		}
	}
	if fs != ts {
		return true // the false condition changes the status, every round, and nothing else does
	}
	if signal < boolMinDistance || signal < boolNoiseFactor*noise {
		return false
	}
	rows := 0
	for w := range diff {
		if inAll(trueLike, w) && inNone(falses, w) || inAll(falses, w) && inNone(trueLike, w) {
			rows++
		}
	}
	return rows >= boolMinRowWords && float64(rows) >= boolRowShare*float64(len(diff))
}

const (
	boolMinDistance = 0.05 // the old 95% word-overlap line: smaller is not a different answer
	boolNoiseFactor = 3.0  // the true/false difference must dwarf the page's own change
	boolMinRowWords = 2    // a row is more than one changed word
	boolRowShare    = 0.5  // most of the difference must be that row
)

func inAll(sets []map[string]bool, w string) bool {
	for _, s := range sets {
		if !s[w] {
			return false
		}
	}
	return true
}

func inNone(sets []map[string]bool, w string) bool {
	for _, s := range sets {
		if s[w] {
			return false
		}
	}
	return true
}

// distance is 1 - the Jaccard overlap of two word sets (0: the same words).
func distance(a, b map[string]bool) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	inter := 0
	for w := range a {
		if b[w] {
			inter++
		}
	}
	return 1 - float64(inter)/float64(len(a)+len(b)-inter)
}

// ---- open redirect ----

// Redirect: the parameter sends the browser to GuardHub's canary host
// (never resolvable, never followed).
type Redirect struct{}

// ID implements Check.
func (Redirect) ID() string { return evidence.CheckActiveRedirect }

// Run implements Check.
func (c Redirect) Run(ctx context.Context, env Env) ([]evidence.Finding, error) {
	var out []evidence.Finding
	for _, pt := range env.Points {
		for _, pid := range []string{"redirect.canary.abs", "redirect.canary.proto"} {
			resp, err := env.send(ctx, active.Probe(c.ID(), pt.URL, pt.Param, payload(pid)))
			if err != nil {
				return out, err
			}
			if resp == nil || !redirectsToCanary(resp) {
				continue
			}
			out = append(out, evidence.New(c.ID(), "open_redirect",
				map[string]string{"path": pt.URL.Path, "param": pt.Param},
				evidence.KindHttpResponse, pt.URL.Scheme+"://"+pt.URL.Host+pt.URL.Path+"?"+pt.Param,
				fmt.Sprintf("GET %s with %s=%s -> HTTP %d, Location: %s (GuardHub's canary host; not followed)",
					pt.URL.Path, pt.Param, payload(pid).Value, resp.Status, evidence.Truncate(resp.Location, 200))))
			break
		}
	}
	return out, nil
}

func redirectsToCanary(r *active.Response) bool {
	loc := r.Location
	if loc == "" {
		if ref := r.Header.Get("Refresh"); ref != "" {
			if i := strings.Index(strings.ToLower(ref), "url="); i >= 0 {
				loc = strings.Trim(strings.TrimSpace(ref[i+4:]), `'"`)
			}
		}
	}
	if loc == "" {
		return false
	}
	u, err := r.URL.Parse(strings.TrimSpace(loc))
	return err == nil && strings.EqualFold(u.Hostname(), active.CanaryHost)
}

// ---- CORS ----

// CORS: a discovered endpoint (not the home page: header_quality covers it)
// grants a foreign origin credentialed access by echoing it: any origin or
// "null" (cors_origin_reflected), or, through a lax allow-list, an origin that
// only starts or only ends with the site's name (cors_lookalike_origin_reflected)
// or any subdomain of it (cors_subdomain_origin_reflected). Each probe is one
// GET with one Origin header; the look-alikes name the request's own host
// ({site} placeholders, payloads.go) and are never resolved or contacted. The
// allow-list probes are sent only where the canary/null answers show a
// per-origin decision (Vary: Origin or Access-Control-Allow-Credentials).
type CORS struct{}

// ID implements Check.
func (CORS) ID() string { return evidence.CheckActiveCors }

const (
	corsMaxFindings  = 3
	corsMaxAllowList = 6 // endpoints that also get the allow-list probes (3 requests each at most)
)

// corsAllowList: the lax allow-list probes in order. A look-alike hit is as bad
// as any origin and ends the endpoint; a subdomain hit is reported on its own.
var corsAllowList = []struct{ pid, key string }{
	{"cors.prefix.origin", "cors_lookalike_origin_reflected"},
	{"cors.suffix.origin", "cors_lookalike_origin_reflected"},
	{"cors.subdomain.origin", "cors_subdomain_origin_reflected"},
}

// corsGranted: the answer lets origin read it with the visitor's cookies. The
// Fetch standard's CORS check compares both values byte for byte: a browser
// refuses a credentialed read for "True" or "TRUE", so only exactly "true"
// counts, and the allowed origin must be exactly the one sent.
func corsGranted(resp *active.Response, origin string) (string, bool) {
	acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
	return acao, acao == origin && strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")) == "true"
}

// Run implements Check.
func (c CORS) Run(ctx context.Context, env Env) ([]evidence.Finding, error) {
	var out []evidence.Finding
	done := map[string]bool{"/": true}
	lax := 0
	for _, pg := range env.Pages {
		if done[pg.URL.Path] || len(out) >= corsMaxFindings {
			continue
		}
		done[pg.URL.Path] = true
		hit, dynamic, err := c.probe(ctx, env, pg, "cors_origin_reflected", "cors.canary.origin", "cors.null.origin")
		if err != nil {
			return out, err
		}
		if hit != nil {
			out = append(out, *hit)
			continue
		}
		// the allow-list probes only where the answer shows a per-origin CORS decision
		if !dynamic || lax >= corsMaxAllowList {
			continue
		}
		lax++
		for _, v := range corsAllowList {
			hit, _, err := c.probe(ctx, env, pg, v.key, v.pid)
			if err != nil {
				return out, err
			}
			if hit != nil {
				out = append(out, *hit)
				break // one finding per endpoint: the look-alike also covers subdomains
			}
		}
	}
	return out, nil
}

// probe sends each payload in turn and returns the first credentialed grant as
// a finding of key. dynamic: some answer showed a per-origin CORS decision
// (Vary: Origin, or an Access-Control-Allow-Credentials header), as a
// dynamic allow-list must send for caches to keep its answers apart.
func (c CORS) probe(ctx context.Context, env Env, pg Page, key string, pids ...string) (*evidence.Finding, bool, error) {
	dynamic := false
	for _, pid := range pids {
		req := active.Probe(c.ID(), pg.URL, "", payload(pid))
		resp, err := env.send(ctx, req)
		if err != nil || resp == nil {
			if err != nil {
				return nil, dynamic, err
			}
			continue
		}
		dynamic = dynamic || varyOrigin(resp) || resp.Header.Get("Access-Control-Allow-Credentials") != ""
		origin := req.Sent()
		if acao, ok := corsGranted(resp, origin); ok {
			f := evidence.New(c.ID(), key,
				map[string]string{"path": pg.URL.Path, "origin": origin},
				evidence.KindHttpHeader, pg.URL.Scheme+"://"+pg.URL.Host+pg.URL.Path,
				fmt.Sprintf("GET %s with Origin: %s -> Access-Control-Allow-Origin: %s, Access-Control-Allow-Credentials: true (the Origin is only a header: nothing was resolved or contacted)",
					pg.URL.Path, origin, acao))
			return &f, dynamic, nil
		}
	}
	return nil, dynamic, nil
}

// varyOrigin: the answer's Vary names Origin (or *).
func varyOrigin(resp *active.Response) bool {
	for _, v := range resp.Header.Values("Vary") {
		for _, f := range strings.Split(v, ",") {
			if f = strings.TrimSpace(f); strings.EqualFold(f, "origin") || f == "*" {
				return true
			}
		}
	}
	return false
}

// ---- SSRF ----

// SSRF: a URL-taking parameter makes the server fetch GuardHub's
// collaborator URL (out of band, unique token per probe).
type SSRF struct{}

// ID implements Check.
func (SSRF) ID() string { return evidence.CheckActiveSsrf }

var urlParamRe = regexp.MustCompile(`(?i)^(url|uri|link|href|src|source|dest|destination|target|image|img|feed|fetch|file|path|callback|webhook|proxy|load|remote|site|domain|host|redirect|next|return|continue|page|doc|document|reference|ref|data)(_?url)?$`)

// Run implements Check.
func (c SSRF) Run(ctx context.Context, env Env) ([]evidence.Finding, error) {
	if env.Collab == nil {
		return nil, nil
	}
	wait := env.OOBWait
	if wait <= 0 {
		wait = 5 * time.Second
	}
	var out []evidence.Finding
	p := payload("ssrf.oob.http")
	for _, pt := range env.Points {
		v := pt.URL.Query().Get(pt.Param)
		if !urlParamRe.MatchString(pt.Param) && !strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://") {
			continue
		}
		tok := active.NewToken()
		if _, err := env.send(ctx, active.OOBProbe(c.ID(), pt.URL, pt.Param, p, env.Collab.URL(tok))); err != nil {
			return out, err
		}
		seen, err := active.WaitSeen(ctx, env.Collab, tok, wait, 250*time.Millisecond)
		if err != nil || !seen {
			continue
		}
		out = append(out, evidence.New(c.ID(), "ssrf_confirmed",
			map[string]string{"path": pt.URL.Path, "param": pt.Param},
			evidence.KindHttpResponse, pt.URL.Scheme+"://"+pt.URL.Host+pt.URL.Path+"?"+pt.Param,
			fmt.Sprintf("GET %s with %s set to GuardHub's collaborator URL -> the server itself fetched it (confirmed out of band)",
				pt.URL.Path, pt.Param)))
	}
	return out, nil
}
