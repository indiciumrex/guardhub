package checks

// source_maps: JavaScript source maps a site serves that embed its original
// front-end source (docs/checks/source_maps.md). A module of its own: it owns
// source_map_exposed, which exposed_files reported before it; while both run in
// one scan the finding is reported once, by source_maps (ownership.go).
//
//   - a map is found from the home page's first same-origin scripts (maxScripts),
//     by the SourceMap / X-SourceMap header or the sourceMappingURL comment, or,
//     when a script has neither, at the script's own address + ".map";
//   - it counts only as a version 3 source map with at least one source and at
//     least one embedded source (sourcesContent): file names alone never count;
//   - never a map on another origin, an inline data: map, a redirect we refuse, or
//     the site's soft-404 answer (a single-page app's shell);
//   - a map is read up to sourceMapCap (16 MiB, the oracle's cap too: bundlers put
//     the large "mappings" string before "sources", so a page-sized cap sees none of
//     a big map); a map larger than that is judged on what was read (parseSourceMap).
//
// Evidence holds the source file names only, never the source.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// sourceMapCap is how much of one source map is read. Maps are fetched one at a
// time and dropped after parsing, so this bounds memory per check run.
const sourceMapCap = 16 << 20

// styleSheetCap is how much of one stylesheet is read. Its map reference is a
// comment at the very end, and one bundled stylesheet often outgrows the 256 KiB
// a page gets (validation lab: pgAdmin 9.20's style.css, 360 KB, ends with
// "sourceMappingURL=style.js.map", a name the ".map" guess never reaches).
// Scripts keep the page read: their inline-map rules are defined on it.
const styleSheetCap = 4 << 20

// SourceMaps implements the source_maps check.
type SourceMaps struct{}

// ID implements Check.
func (SourceMaps) ID() string { return evidence.CheckSourceMaps }

// Run implements Check.
func (SourceMaps) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	f := newFetcher(t)
	base, err := f.baseline(ctx)
	if err != nil {
		return nil, err
	}
	root, err := f.get(ctx, "/")
	if err != nil {
		return nil, err
	}
	var out []evidence.Finding
	if root != nil && root.StatusCode == 200 && !root.RedirectRefused {
		if out, err = sourceMapFindings(ctx, f, root, base, evidence.CheckSourceMaps); err != nil {
			return out, err
		}
	}
	return out, f.done()
}

// Depth of the source_maps module (exposed_files keeps its original reach until it
// hands the surface over: maxScripts scripts, external maps only). Up to
// sourceMapScripts scripts and sourceMapStyles stylesheets, each with its map, plus
// the home page and the soft-404 baseline stay within the 16 requests the scan
// holds for every non-bulk check (queue/budgetshare.go).
const (
	sourceMapScripts = 5
	sourceMapStyles  = 2
)

var (
	// a stylesheet link: rel and href in any order
	linkTagRe  = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	linkRelRe  = regexp.MustCompile(`(?is)\brel\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	linkHrefRe = regexp.MustCompile(`(?is)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	// a CSS map reference: /*# sourceMappingURL=... */ on its own line
	cssMapRe = regexp.MustCompile(`(?m)^[ \t]*/\*[#@] sourceMappingURL=([^\s'"*]+)\s*\*/\s*$`)
	// an inline JSON source map, base64-encoded (the form every bundler writes)
	inlineMapRe = regexp.MustCompile(`(?m)^[ \t]*//[#@] sourceMappingURL=data:application/json(?:;charset=[A-Za-z0-9_-]+)?;base64,([A-Za-z0-9+/]*={0,2})[ \t]*\r?$`)
)

// sourceMapFindings follows the home page's same-origin scripts (and, for the
// source_maps module, stylesheets) to their source maps and reports maps that
// embed the original source, as checkID. A script without a reference (no
// SourceMap header, no sourceMappingURL comment) is tried at its own address
// plus ".map", the name every bundler writes, judged by the same content rules
// and the soft-404 baseline. The source_maps module also reads inline data: maps.
func sourceMapFindings(ctx context.Context, f *fetcher, root, base *probe.Response, checkID string) ([]evidence.Finding, error) {
	deep := checkID == evidence.CheckSourceMaps
	limit := maxScripts
	if deep {
		limit = sourceMapScripts
	}
	var out []evidence.Finding
	var scripts []*url.URL
	for _, m := range scriptSrcRe.FindAllSubmatch(root.Body, -1) {
		if len(scripts) == limit {
			break
		}
		if js, ok := sameOrigin(root.URL, string(m[1])); ok {
			scripts = append(scripts, js)
		}
	}
	for _, js := range scripts {
		fd, err := assetSourceMap(ctx, f, base, js, false, deep, checkID)
		if err != nil {
			return out, err
		}
		if fd != nil {
			out = append(out, *fd)
		}
	}
	if !deep {
		return out, nil
	}
	styles := 0
	for _, tag := range linkTagRe.FindAll(root.Body, -1) {
		if styles == sourceMapStyles {
			break
		}
		if !hasToken(attrValue(linkRelRe, tag), "stylesheet") {
			continue
		}
		css, ok := sameOrigin(root.URL, attrValue(linkHrefRe, tag))
		if !ok {
			continue
		}
		styles++
		fd, err := assetSourceMap(ctx, f, base, css, true, deep, checkID)
		if err != nil {
			return out, err
		}
		if fd != nil {
			out = append(out, *fd)
		}
	}
	return out, nil
}

// attrValue is the first value re captures in tag (double-, single- or unquoted).
func attrValue(re *regexp.Regexp, tag []byte) string {
	m := re.FindSubmatch(tag)
	if m == nil {
		return ""
	}
	for _, g := range m[1:] {
		if len(g) > 0 {
			return strings.TrimSpace(string(g))
		}
	}
	return ""
}

// assetSourceMap fetches one script or stylesheet and returns a finding when its
// source map embeds the original source (nil when it does not).
func assetSourceMap(ctx context.Context, f *fetcher, base *probe.Response, asset *url.URL, css, deep bool, checkID string) (*evidence.Finding, error) {
	var resp *probe.Response
	var err error
	if css {
		resp, err = f.getLarge(ctx, asset.String(), styleSheetCap)
	} else {
		resp, err = f.getURL(ctx, asset.String())
	}
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.StatusCode != 200 || (deep && resp.RedirectRefused) || sameAsBaseline(resp, base) {
		return nil, nil
	}
	kind, ext := "Script", ".js"
	if css {
		kind, ext = "Stylesheet", ".css"
	}
	ref := resp.Header.Get("SourceMap")
	if ref == "" {
		ref = resp.Header.Get("X-SourceMap")
	}
	if ref == "" {
		tail := resp.Body
		if len(tail) > 4096 {
			tail = tail[len(tail)-4096:]
		}
		re := sourceMapRe
		if css {
			re = cssMapRe
		}
		if mm := re.FindAllSubmatch(tail, -1); len(mm) > 0 {
			ref = string(mm[len(mm)-1][1])
		}
	}
	if !css && deep && (ref == "" || strings.HasPrefix(ref, "data:")) {
		if fd := inlineSourceMap(resp, asset, checkID); fd != nil {
			return fd, nil
		}
	}
	if strings.HasPrefix(ref, "data:") {
		return nil, nil
	}
	guessed := ref == ""
	var mapURL *url.URL
	if guessed {
		if !strings.HasSuffix(strings.ToLower(asset.Path), ext) {
			return nil, nil
		}
		u := *asset
		u.RawQuery, u.Path, u.RawPath = "", asset.Path+".map", ""
		mapURL = &u
	} else {
		var ok bool
		if mapURL, ok = sameOrigin(asset, ref); !ok {
			return nil, nil
		}
	}
	mresp, err := f.getLarge(ctx, mapURL.String(), sourceMapCap)
	if err != nil {
		return nil, err
	}
	if mresp == nil || mresp.StatusCode != 200 || mresp.RedirectRefused || sameAsBaseline(mresp, base) {
		return nil, nil
	}
	sm, ok := parseSourceMap(mresp.Body, mresp.Truncated)
	if !ok {
		return nil, nil
	}
	how := fmt.Sprintf("%s %s points to %s", kind, asset.Path, mapURL.Path)
	if guessed {
		how = fmt.Sprintf("%s %s has no source map reference, but %s", kind, asset.Path, mapURL.Path)
	}
	fd := sourceMapFinding(checkID, mapURL, how+" (HTTP 200)", sm)
	return &fd, nil
}

// inlineSourceMap reads a base64 data: source map at the end of a script. A
// script cut off by the page read cap inside the map is judged like a capped
// map file (parseSourceMap): only what was read in full counts.
func inlineSourceMap(resp *probe.Response, js *url.URL, checkID string) *evidence.Finding {
	mm := inlineMapRe.FindAllSubmatchIndex(resp.Body, -1)
	partial := false
	var b64 []byte
	switch {
	case len(mm) > 0:
		last := mm[len(mm)-1]
		b64 = resp.Body[last[2]:last[3]]
		// "$" also matches at the end of a body the read cap cut off
		partial = resp.Truncated && last[1] == len(resp.Body)
	case resp.Truncated:
		// the map runs past the read cap: the regexp needs its line end, so take
		// the base64 after the last inline reference
		i := bytes.LastIndex(resp.Body, []byte("sourceMappingURL=data:application/json"))
		if i < 0 {
			return nil
		}
		j := bytes.Index(resp.Body[i:], []byte(";base64,"))
		if j < 0 {
			return nil
		}
		b64 = resp.Body[i+j+len(";base64,"):]
		if bytes.IndexFunc(b64, func(c rune) bool { return !isBase64Char(c) }) >= 0 {
			return nil // not a cut-off map: something follows it
		}
		partial = true
	default:
		return nil
	}
	if partial {
		b64 = b64[:len(b64)/4*4]
	}
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(b64)))
	n, err := base64.StdEncoding.Decode(raw, b64)
	if err != nil {
		return nil
	}
	sm, ok := parseSourceMap(raw[:n], partial)
	if !ok {
		return nil
	}
	fd := sourceMapFinding(checkID, js, fmt.Sprintf("Script %s (HTTP 200) ends with an inline data: source map", js.Path), sm)
	return &fd
}

func isBase64Char(c rune) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

// sourceMapFinding is the source_map_exposed finding for a map at loc.
func sourceMapFinding(checkID string, loc *url.URL, how string, sm sourceMapInfo) evidence.Finding {
	count := strconv.Itoa(sm.embedded)
	read := ""
	if sm.partial {
		count += "+"
		read = " (read capped: at least this many)"
	}
	return evidence.New(checkID, "source_map_exposed",
		map[string]string{"path": evidence.Truncate(loc.Path, 200), "source_count": count},
		evidence.KindHttpResponse, loc.String(),
		fmt.Sprintf("%s, a version 3 source map embedding the original source of %s file(s)%s: %s",
			how, count, read, evidence.Truncate(strings.Join(sm.sources, ", "), 300)))
}

type sourceMapInfo struct {
	sources  []string
	embedded int  // sourcesContent entries holding source
	partial  bool // the body was capped: embedded is a lower bound
}

// parseSourceMap accepts a version 3 source map with at least one source and at
// least one embedded source. A complete body is decoded whole. A capped body
// (large maps routinely exceed the read cap) is walked token by token: it counts
// only when "version": 3 and a non-empty "sources" were read in full and the
// "sourcesContent" array was reached with an entry that holds source (complete,
// or cut off by the cap after at least 16 bytes of text). Anything else, such
// as a map whose sourcesContent lies beyond the cap, is not reported.
func parseSourceMap(body []byte, truncated bool) (sourceMapInfo, bool) {
	var info sourceMapInfo
	if !truncated {
		var sm struct {
			Version        int       `json:"version"`
			Sources        []string  `json:"sources"`
			SourcesContent []*string `json:"sourcesContent"`
		}
		if json.Unmarshal(body, &sm) != nil || sm.Version != 3 || len(sm.Sources) == 0 {
			return info, false
		}
		for _, s := range sm.SourcesContent {
			if s != nil && strings.TrimSpace(*s) != "" {
				info.embedded++
			}
		}
		info.sources = sm.Sources
		return info, info.embedded > 0
	}
	info.partial = true
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return info, false
	}
	version := false
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			break
		}
		key, _ := kt.(string)
		switch key {
		case "version":
			var v json.Number
			if dec.Decode(&v) != nil {
				return info, false
			}
			version = v.String() == "3"
		case "sources":
			if dec.Decode(&info.sources) != nil {
				return info, false
			}
		case "sourcesContent":
			if !version || len(info.sources) == 0 {
				return info, false
			}
			if t, err := dec.Token(); err != nil || t != json.Delim('[') {
				return info, false
			}
			for dec.More() {
				off := dec.InputOffset()
				var s *string
				if dec.Decode(&s) != nil {
					// cut off inside this entry: count it only if it is a string
					// that already holds text
					rest := bytes.TrimLeft(body[off:], " \t\r\n,")
					if len(rest) > 16 && rest[0] == '"' && len(bytes.TrimSpace(rest[1:])) >= 16 {
						info.embedded++
					}
					return info, info.embedded > 0
				}
				if s != nil && strings.TrimSpace(*s) != "" {
					info.embedded++
				}
			}
			return info, info.embedded > 0
		default:
			var skip json.RawMessage
			if dec.Decode(&skip) != nil {
				return info, false
			}
		}
	}
	return info, false
}
