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
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// sourceMapCap is how much of one source map is read. Maps are fetched one at a
// time and dropped after parsing, so this bounds memory per check run.
const sourceMapCap = 16 << 20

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

// sourceMapFindings follows the home page's first same-origin scripts to their
// source maps and reports maps that embed the original source, as checkID. A script without a
// reference (no SourceMap header, no sourceMappingURL comment) is tried at its
// own address plus ".map", the name every bundler writes, judged by the same
// content rules and the soft-404 baseline.
func sourceMapFindings(ctx context.Context, f *fetcher, root, base *probe.Response, checkID string) ([]evidence.Finding, error) {
	var out []evidence.Finding
	seen := 0
	for _, m := range scriptSrcRe.FindAllSubmatch(root.Body, -1) {
		if seen == maxScripts {
			break
		}
		js, ok := sameOrigin(root.URL, string(m[1]))
		if !ok {
			continue
		}
		seen++
		resp, err := f.getURL(ctx, js.String())
		if err != nil {
			return out, err
		}
		if resp == nil || resp.StatusCode != 200 || sameAsBaseline(resp, base) {
			continue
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
			if mm := sourceMapRe.FindAllSubmatch(tail, -1); len(mm) > 0 {
				ref = string(mm[len(mm)-1][1])
			}
		}
		if strings.HasPrefix(ref, "data:") {
			continue
		}
		guessed := ref == ""
		var mapURL *url.URL
		if guessed {
			if !strings.HasSuffix(strings.ToLower(js.Path), ".js") {
				continue
			}
			u := *js
			u.RawQuery, u.Path, u.RawPath = "", js.Path+".map", ""
			mapURL = &u
		} else if mapURL, ok = sameOrigin(js, ref); !ok {
			continue
		}
		mresp, err := f.getLarge(ctx, mapURL.String(), sourceMapCap)
		if err != nil {
			return out, err
		}
		if mresp == nil || mresp.StatusCode != 200 || mresp.RedirectRefused || sameAsBaseline(mresp, base) {
			continue
		}
		sm, ok := parseSourceMap(mresp.Body, mresp.Truncated)
		if !ok {
			continue
		}
		count := strconv.Itoa(sm.embedded)
		if sm.partial {
			count += "+"
		}
		how := fmt.Sprintf("Script %s points to %s", js.Path, mapURL.Path)
		if guessed {
			how = fmt.Sprintf("Script %s has no source map reference, but %s", js.Path, mapURL.Path)
		}
		read := ""
		if sm.partial {
			read = " (read capped: at least this many)"
		}
		out = append(out, evidence.New(checkID, "source_map_exposed",
			map[string]string{"path": evidence.Truncate(mapURL.Path, 200), "source_count": count},
			evidence.KindHttpResponse, mapURL.String(),
			fmt.Sprintf("%s (HTTP 200), a version 3 source map embedding the original source of %s file(s)%s: %s",
				how, count, read, evidence.Truncate(strings.Join(sm.sources, ", "), 300))))
	}
	return out, nil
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
