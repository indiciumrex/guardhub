package checks

// frontend_sca (docs/checks/frontend_sca.md): vulnerable open-source libraries
// inside the JavaScript a site serves, including the ones a bundler (webpack,
// esbuild, Rollup, Vite) merged into the site's own bundles and stripped of
// their banner comment. A module of its own: it owns the finding js_libraries
// reported before (vulnerable_js_library); while
// both run in one scan the library is reported once, by frontend_sca
// (ownership.go).
//
// It reads what js_libraries reads (banners, well-known CDN paths), plus:
//   - every same-origin <script src> of the home page (up to fscaMaxScripts),
//     not only the first few, each read whole up to fscaBodyCap, not only the
//     first 256 KiB;
//   - bundled copies, by the version assignment the library's own code makes,
//     anchored to code that only that library has (bundleMarkers). A version
//     string alone never counts.
//
// The version is still certain or nothing: same OSV lookup, same verdict, same
// medium severity as js_libraries.

import (
	"bytes"
	"context"
	"regexp"

	"github.com/hksolutions/guardhub/apps/scanner/internal/deps"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

// FrontendSCA implements the frontend_sca check.
type FrontendSCA struct {
	OSV *deps.OSV
}

// ID implements Check.
func (FrontendSCA) ID() string { return evidence.CheckFrontendSca }

const (
	fscaMaxScripts = 40       // <script src> tags read from the home page
	fscaMaxFetches = 30       // same-origin scripts fetched (scripts reused from the GET cache are free)
	fscaBodyCap    = 16 << 20 // one script, read whole up to this
	fscaMaxBytes   = 64 << 20 // all scripts of one scan together
	// fscaReserve: requests of the scan budget (220 by default) this check
	// never spends, so the checks after it still run on a site with many
	// scripts. Full-lab run 49143948857: without it, WordPress ran out of budget
	// and frontend_sca and cloud_storage failed.
	fscaReserve = 60
)

// Run implements Check.
func (c FrontendSCA) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	return libraryScan{check: evidence.CheckFrontendSca, key: "vulnerable_js_library", osv: c.OSV,
		maxScripts: fscaMaxScripts, maxFetches: fscaMaxFetches, bodyCap: fscaBodyCap, maxBytes: fscaMaxBytes,
		bundles: true, perLibrary: true, reserve: fscaReserve}.run(ctx, t)
}

// bundleHit is one library version read from bundled code.
type bundleHit struct {
	npm, version, evidence string
}

const semver = `(?P<v>\d+\.\d+\.\d+)`

// sep is the end of one statement and the start of the next: a comma or
// semicolon (or neither: a line break, ASI), with any block comments between.
const sep = `\s*[,;]?\s*(?:/\*[^*]*\*+(?:[^/*][^*]*\*+)*/\s*)*`

// bundleMarker reads one library's version from its own code as bundlers emit
// it (minified or not). re's group "v" is the version; the named groups "a", "b"
// (and "c") are the identifiers that must be the same object for the match to
// count (Go's regexp has no back-references).
type bundleMarker struct {
	npm     string
	keyword string // cheap prefilter: must occur in the body
	re      *regexp.Regexp
}

var bundleMarkers = []bundleMarker{
	// Moment: `hooks.version = '2.30.1'; setHookCallback(createLocal); hooks.fn = proto; ...
	// hooks.isMoment = isMoment;` -> `y.version="2.30.1",B(pe),y.fn=x,y.min=...,y.isMoment=...`.
	{npm: "moment", keyword: "isMoment", re: regexp.MustCompile(`(?P<a>[A-Za-z_$][\w$]*)\.version\s*=\s*["']` + semver + `["']` + sep + `[^,;\n]{1,40}` + sep + `(?P<b>[A-Za-z_$][\w$]*)\.fn\s*=\s*[\w$]+` + sep + `[\s\S]{0,1000}?(?P<c>[A-Za-z_$][\w$]*)\.isMoment\s*=`)},
	// DOMPurify: `DOMPurify.version = '3.2.4'; DOMPurify.removed = [];` -> `y.version="3.2.4",y.removed=[]`.
	{npm: "dompurify", keyword: "removed", re: regexp.MustCompile(`(?P<a>[A-Za-z_$][\w$]*)\.version\s*=\s*["']` + semver + `["']` + sep + `(?P<b>[A-Za-z_$][\w$]*)\.removed\s*=\s*\[\]`)},
	// lodash, the constants as declared: `var VERSION = '4.17.21'; var LARGE_ARRAY_SIZE = 200;
	// var CORE_ERROR_TEXT = 'Unsupported core-js use. Try https://npms.io/search?q=ponyfill.'`.
	{npm: "lodash", keyword: "ponyfill", re: regexp.MustCompile(`=\s*["']` + semver + `["']` + sep + `(?:var\s+)?[\w$]+\s*=\s*200` + sep + `(?:var\s+)?[\w$]+\s*=\s*["']Unsupported core-js use\. Try https://npms\.io/search\?q=ponyfill\.["']`)},
	// lodash, with the constant inlined by a minifier: `lodash.VERSION = VERSION;` followed by
	// `arrayEach(['bind', 'bindKey', 'curry', 'curryRight', 'partial', 'partialRight'], ...`.
	{npm: "lodash", keyword: "bindKey", re: regexp.MustCompile(`[A-Za-z_$][\w$]*\.VERSION\s*=\s*["']` + semver + `["']` + sep + `[\w$]+\(\s*\[\s*["']bind["']\s*,\s*["']bindKey["']\s*,\s*["']curry["']\s*,\s*["']curryRight["']\s*,\s*["']partial["']\s*,\s*["']partialRight["']\s*\]`)},
	// Bootstrap 3, its alert plugin: `Alert.VERSION = '3.4.1'; Alert.TRANSITION_DURATION = 150;
	// Alert.prototype.close = function (e) {` -> `i.VERSION="3.4.1",i.TRANSITION_DURATION=150,i.prototype.close=`.
	{npm: "bootstrap", keyword: "TRANSITION_DURATION", re: regexp.MustCompile(`(?P<a>[A-Za-z_$][\w$]*)\.VERSION\s*=\s*["'](?P<v>3\.\d+\.\d+)["']` + sep + `(?P<b>[A-Za-z_$][\w$]*)\.TRANSITION_DURATION\s*=\s*150` + sep + `(?P<c>[A-Za-z_$][\w$]*)\.prototype\.close\s*=\s*function`)},
}

// bundleVersions returns the libraries bundleMarkers find in body, one per
// library (its first match whose identifiers agree).
func bundleVersions(body []byte) []bundleHit {
	var out []bundleHit
	done := map[string]bool{}
	for _, m := range bundleMarkers {
		if done[m.npm] || !bytes.Contains(body, []byte(m.keyword)) {
			continue
		}
		v := m.re.SubexpIndex("v")
		for _, idx := range m.re.FindAllSubmatchIndex(body, -1) {
			if !sameObject(m.re, body, idx) {
				continue
			}
			done[m.npm] = true
			out = append(out, bundleHit{npm: m.npm, version: string(body[idx[2*v]:idx[2*v+1]]), evidence: string(body[idx[0]:min(idx[1], idx[0]+160)])})
			break
		}
	}
	return out
}

// sameObject reports whether the named groups a, b and c (those present) of one
// match name the same identifier.
func sameObject(re *regexp.Regexp, body []byte, idx []int) bool {
	var first string
	for i, name := range re.SubexpNames() {
		if name != "a" && name != "b" && name != "c" {
			continue
		}
		if idx[2*i] < 0 {
			return false
		}
		v := string(body[idx[2*i]:idx[2*i+1]])
		if first == "" {
			first = v
		} else if v != first {
			return false
		}
	}
	return true
}
