package checks

// info_leak: technical details a site gives away: software versions and
// internal addresses in headers, stack traces and debug pages on a 404 probe,
// and directory listings. Only GETs of the root, one fixed non-existent path
// and a few common asset directories.

import (
	"context"
	"regexp"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// InfoLeak implements the info_leak check.
type InfoLeak struct{}

// ID implements Check.
func (InfoLeak) ID() string { return evidence.CheckInfoLeak }

var (
	// product/1.2 (Apache/2.4.41, nginx/1.18.0), or any dotted version
	// (Jetty(9.4.51.v20230217)): the second form is ZAP rule 10036's.
	serverVersionRe = regexp.MustCompile(`[A-Za-z][\w.\-]*/\d+(?:\.\d+)*|\d+\.\d+`)
	anyDigitRe      = regexp.MustCompile(`\d`)

	// Stack trace signatures, checked in order.
	stackTraceSigs = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"Python traceback", regexp.MustCompile(`Traceback \(most recent call last\):`)},
		{"Java stack trace", regexp.MustCompile(`\bat [\w$.]+\([\w$]+\.java:\d+\)`)},
		{".NET stack trace", regexp.MustCompile(`Server Error in '[^']*' Application|\bat [\w.<>` + "`" + `+]+\([^)\n]*\) in [^\n]+:line \d+`)},
		{"PHP error", regexp.MustCompile(`(?i)\b(?:fatal error|parse error|uncaught exception|warning|notice)\b(?:</b>)?:[\s\S]{0,800}?\bon line\s*(?:<b>)?\s*\d+`)},
		{"Node.js stack trace", regexp.MustCompile(`\n\s+at [^\n]*\((?:/|[A-Za-z]:\\)[^)\n]+\.(?:js|mjs|cjs|ts):\d+:\d+\)`)},
		{"Ruby backtrace", regexp.MustCompile(`\.rb:\d+:in [` + "`" + `']`)},
		// Go runtime traceback (panic output, runtime/debug.Stack): the goroutine
		// header, a frame's call line, then its tab-indented file.go:line.
		{"Go stack trace", regexp.MustCompile(`(?m)^goroutine \d+ \[[^\]\n]+\]:\r?\n[^\n]+\)\r?\n\t[^\n]+\.go:\d+`)},
	}

	// Debug-mode signatures: framework → predicate.
	debugSigs = []struct {
		framework string
		match     func([]byte) bool
	}{
		{"Django", bodyAll("DEBUG = True", "django")},
		{"Laravel", func(b []byte) bool {
			return bodyAll("laravel")(b) && bodyAny("ignition", "window.ignite")(b)
		}},
		{"Ruby on Rails", bodyAny("Action Controller: Exception caught", "Rails.root:")},
		{"Flask (Werkzeug)", bodyAny("Werkzeug Debugger", "__debugger__")},
		// ASP.NET Core's Developer Exception Page (UseDeveloperExceptionPage,
		// the Development environment): its heading and its stack tab.
		{"ASP.NET Core", bodyAll("An unhandled exception occurred while processing the request.", `id="stackpage"`)},
		// Symfony's ErrorHandler debug page (APP_DEBUG=1), shown even on a 404.
		{"Symfony", bodyAll("Symfony Exception", "exception-message-wrapper")},
	}

	directoryListingRe = regexp.MustCompile(`(?i)<title>\s*Index of /|<h1>\s*Index of /|<title>\s*Directory listing for /|\[To Parent Directory\]`)
)

// listingPaths: root first, then common asset directories.
var listingPaths = []string{"/", "/uploads/", "/images/", "/assets/", "/static/", "/backup/"}

// Run implements Check.
func (c InfoLeak) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	f := newFetcher(t)
	var out []evidence.Finding

	root, err := f.get(ctx, "/")
	if err != nil {
		return nil, err
	}
	if root != nil {
		out = append(out, c.headerFindings(root)...)
	}

	notFound, err := f.baseline(ctx)
	if err != nil {
		return out, err
	}
	out = append(out, c.internalIPFindings(t, root, notFound)...)

	// Debug pages and stack traces: on the 404 probe first, then the root.
	debugSeen := false
	for _, page := range []struct {
		resp *probe.Response
		path string
	}{{notFound, baselinePath}, {root, "/"}} {
		if page.resp == nil || debugSeen {
			continue
		}
		if fw, ok := debugFramework(page.resp.Body); ok {
			debugSeen = true
			out = append(out, evidence.New(c.ID(), "debug_mode_enabled", map[string]string{"framework": fw},
				evidence.KindHttpResponse, t.URL(page.path), signaturePayload(page.resp, fw+" debug page")))
			continue
		}
		if name, line, ok := stackTrace(page.resp.Body); ok {
			out = append(out, evidence.New(c.ID(), "stack_trace_exposed", map[string]string{"path": page.path},
				evidence.KindHttpResponse, t.URL(page.path), signaturePayload(page.resp, name)+"\nExcerpt: "+line))
			break
		}
	}

	// One directory-listing finding is enough: the fix is server-wide.
	for _, p := range listingPaths {
		resp, err := f.get(ctx, p)
		if err != nil {
			return out, err
		}
		if resp != nil && resp.StatusCode == 200 && directoryListingRe.Match(resp.Body) && !sameAsBaseline(resp, notFound) {
			out = append(out, evidence.New(c.ID(), "directory_listing_enabled", map[string]string{"path": p},
				evidence.KindHttpResponse, t.URL(p), signaturePayload(resp, `"Index of /" directory listing`)))
			break
		}
	}
	return out, f.done()
}

func (c InfoLeak) headerFindings(resp *probe.Response) []evidence.Finding {
	var out []evidence.Finding
	loc := resp.URL.String()
	if v := strings.TrimSpace(resp.Header.Get("Server")); v != "" && serverVersionRe.MatchString(v) {
		out = append(out, evidence.New(c.ID(), "server_version_disclosed", map[string]string{"header": "Server", "value": v},
			evidence.KindHttpHeader, loc+"#header=Server", "Server: "+v))
	}
	for _, h := range []string{"X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"} {
		v := strings.TrimSpace(resp.Header.Get(h))
		if v == "" {
			continue
		}
		// a version is any digit: PHP/7.4.3, PHP 8, 4.0.30319 (plain Express or
		// ASP.NET name no version)
		if anyDigitRe.MatchString(v) {
			out = append(out, evidence.New(c.ID(), "framework_version_disclosed", map[string]string{"header": h, "value": v},
				evidence.KindHttpHeader, loc+"#header="+h, h+": "+v))
		}
	}
	return out
}

func debugFramework(body []byte) (string, bool) {
	for _, s := range debugSigs {
		if s.match(body) {
			return s.framework, true
		}
	}
	return "", false
}

// stackTrace returns the signature name and the matched line (masked,
// shortened) when body contains a stack trace.
func stackTrace(body []byte) (string, string, bool) {
	for _, s := range stackTraceSigs {
		if loc := s.re.FindIndex(body); loc != nil {
			line := strings.TrimSpace(string(body[loc[0]:loc[1]]))
			return s.name, evidence.MaskURLCredentials(evidence.Truncate(line, 200)), true
		}
	}
	return "", "", false
}

// internalIPHeaders: response headers that carry server-side addresses
// (redirect targets, proxy hops, backend names). Request-echo headers are
// left out: they show the scanner's own address, not the site's.
var internalIPHeaders = []string{"Location", "Content-Location", "Refresh", "Via", "X-Backend-Server", "X-Server-IP", "X-Upstream", "X-Real-Server", "X-Served-By"}

// privateIPRe: RFC 1918 addresses, dotted or in AWS host names
// (ip-10-0-1-5), the ranges of ZAP rule 2.
var privateIPRe = regexp.MustCompile(`(?:^|[^\d.])(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?:[^\d.]|\.?$)|\bip-(10-\d{1,3}-\d{1,3}-\d{1,3}|172-(?:1[6-9]|2\d|3[01])-\d{1,3}-\d{1,3}|192-168-\d{1,3}-\d{1,3})\b`)

// privateIPIn returns the first RFC 1918 address in v (AWS names as dotted),
// skipping one equal to the scanned host itself.
func privateIPIn(v, host string) string {
	for _, m := range privateIPRe.FindAllStringSubmatch(v, -1) {
		ip := m[1]
		if ip == "" {
			ip = strings.ReplaceAll(m[2], "-", ".")
		}
		if !validIPv4(ip) || ip == host {
			continue
		}
		return ip
	}
	return ""
}

func validIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) > 1 && p[0] == '0' {
			return false
		}
		n := 0
		for _, r := range p {
			n = n*10 + int(r-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}

// internalIPFindings: one finding per header that names a private address,
// on the home page or the 404 probe.
func (c InfoLeak) internalIPFindings(t Target, pages ...*probe.Response) []evidence.Finding {
	var out []evidence.Finding
	seen := map[string]bool{}
	for _, resp := range pages {
		if resp == nil {
			continue
		}
		for _, h := range internalIPHeaders {
			if seen[h] {
				continue
			}
			for _, v := range resp.Header.Values(h) {
				if ip := privateIPIn(v, t.Host()); ip != "" {
					seen[h] = true
					out = append(out, evidence.New(c.ID(), "internal_ip_disclosed", map[string]string{"header": h, "value": ip},
						evidence.KindHttpHeader, resp.URL.String()+"#header="+h, h+": "+evidence.Truncate(v, 200)))
					break
				}
			}
		}
	}
	return out
}
