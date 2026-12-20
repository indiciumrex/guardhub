package checks

// js_secrets (ADR-0007, "content signals: keys in JS bundles"): credentials
// shipped to every visitor's browser, in the home page's HTML (inline scripts,
// attributes), in its same-origin scripts, or in the ORIGINAL SOURCE a script's
// source map embeds (docs/checks/js_secrets.md).
//
// The provider rules are repo_secrets' (secret_rules.go): a fixed prefix or
// structure only that provider's credentials have, plus the placeholder and
// entropy filters. Publishable keys meant for browsers (Google browser API
// keys, Stripe publishable keys, Firebase web config) have no rule. The
// generic "password = ..." rule is not used here: minified code is full of
// such names with labels as values.
//
//   - secret_in_javascript: a live credential (repo_secrets' hardcoded_secret
//     rules).
//   - test_secret_in_javascript: a test-mode credential (e.g. Stripe sk_test_).
//
// Scripts: the first 10 <script src> tags of the home page, at most 6
// same-origin ones fetched, each read up to the probe's 256 KiB. Cross-origin
// scripts are never fetched. For every fetched same-origin script, its source
// map is followed exactly as exposed_files' source_map_exposed does (a
// SourceMap/X-SourceMap header, else the last //# sourceMappingURL= comment;
// same-origin, non-data: maps only), and the original source the map embeds
// (sourcesContent) is scanned too: a credential minification stripped from the
// delivered bundle is still shipped, in full, inside the map. A map larger than
// the probe's 256 KiB is truncated and so never parses: the finding is missed,
// never guessed. Evidence holds masked values only.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
	"github.com/hksolutions/guardhub/apps/scanner/internal/repo"
)

// JSSecrets implements the js_secrets check.
type JSSecrets struct{}

// ID implements Check.
func (JSSecrets) ID() string { return evidence.CheckJsSecrets }

// Run implements Check.
func (c JSSecrets) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	f := newFetcher(t)
	sources, err := pageSources(ctx, f)
	if err != nil {
		return nil, err
	}
	if sources == nil {
		return nil, f.done()
	}
	var out []evidence.Finding
	for _, s := range sources {
		hits := scanFileForSecrets(repo.File{Path: s.url, Data: s.body})
		sort.Slice(hits, func(i, j int) bool { return hits[i].rule < hits[j].rule })
		for _, h := range hits {
			var key string
			switch h.key {
			case "hardcoded_secret":
				key = "secret_in_javascript"
			case "test_mode_secret":
				key = "test_secret_in_javascript"
			default:
				continue // generic_secret: not used on browser code
			}
			where := s.url
			if s.fromMap {
				where = "the original source embedded in source map " + s.url
			}
			payload := fmt.Sprintf("rule %s in %s (line %d): value %s", h.rule, where, h.line, evidence.MaskSecret(h.firstValue))
			if n := len(h.values); n > 1 {
				payload += fmt.Sprintf(" and %d more", n-1)
			}
			out = append(out, evidence.New(c.ID(), key, map[string]string{
				"secret_type": h.paramValue,
				"script":      evidence.Truncate(s.url, 200),
				"count":       fmt.Sprint(len(h.values)),
			}, evidence.KindHttpResponse, s.url+"#"+h.rule, payload))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.Compare(out[i].Evidence.Location, out[j].Evidence.Location) < 0 })
	return out, f.done()
}

// pageSource is one body a browser receives from the site: the home page, a
// same-origin script, or the original source a script's source map embeds.
type pageSource struct {
	url     string
	body    []byte
	fromMap bool
}

// pageSources is the fetch surface js_secrets and baas_config share:
// the home page (a 200 HTML document), the first jsMaxScripts <script src>
// tags of which at most jsMaxFetches same-origin scripts are fetched (an HTML
// answer is an error page or a catch-all, not the script), and for each the
// original source its source map embeds (sourceMapReconstruct). nil, nil when
// the home page is not a document.
func pageSources(ctx context.Context, f *fetcher) ([]pageSource, error) {
	root, err := f.get(ctx, "/")
	if err != nil {
		return nil, err
	}
	if root == nil || root.StatusCode != 200 || root.RedirectRefused || !isHTMLDocument(root) {
		return nil, nil
	}
	sources := []pageSource{{url: root.URL.String(), body: root.Body}}
	fetched := 0
	for i, m := range scriptSrcRe.FindAllSubmatch(root.Body, -1) {
		if i == jsMaxScripts || fetched == jsMaxFetches {
			break
		}
		js, ok := sameOrigin(root.URL, string(m[1]))
		if !ok {
			continue
		}
		fetched++
		resp, err := f.getURL(ctx, js.String())
		if err != nil {
			return nil, err
		}
		if resp == nil || resp.StatusCode != 200 || resp.RedirectRefused || isHTMLDocument(resp) {
			continue
		}
		sources = append(sources, pageSource{url: js.String(), body: resp.Body})
		// A credential stripped by minification is still shipped in the map.
		mapURL, orig, ok, err := sourceMapReconstruct(ctx, f, js, resp)
		if err != nil {
			return nil, err
		}
		if ok {
			sources = append(sources, pageSource{url: mapURL, body: orig, fromMap: true})
		}
	}
	return sources, nil
}

// sourceMapReconstruct follows a fetched same-origin script to its source map
// and returns (map URL, the original source the map embeds). Discovery matches
// exposed_files' source_map_exposed exactly: a SourceMap or X-SourceMap
// response header, else the last //# sourceMappingURL= comment in the script's
// last 4 KiB; only a same-origin, non-data: map is fetched. A truncated map
// (over the probe's 256 KiB) never parses, so nothing is reconstructed. Every
// non-empty sourcesContent entry is joined with newlines, so one credential is
// reported once per (map, rule) regardless of which source file holds it.
func sourceMapReconstruct(ctx context.Context, f *fetcher, script *url.URL, resp *probe.Response) (string, []byte, bool, error) {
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
	if ref == "" || strings.HasPrefix(ref, "data:") {
		return "", nil, false, nil
	}
	mapURL, ok := sameOrigin(script, ref)
	if !ok {
		return "", nil, false, nil
	}
	mresp, err := f.getURL(ctx, mapURL.String())
	if err != nil {
		return "", nil, false, err
	}
	if mresp == nil || mresp.StatusCode != 200 || mresp.RedirectRefused || mresp.Truncated {
		return "", nil, false, nil
	}
	var sm struct {
		Version        int       `json:"version"`
		SourcesContent []*string `json:"sourcesContent"`
	}
	if json.Unmarshal(mresp.Body, &sm) != nil || sm.Version != 3 {
		return "", nil, false, nil
	}
	var b strings.Builder
	for _, s := range sm.SourcesContent {
		if s != nil && strings.TrimSpace(*s) != "" {
			b.WriteString(*s)
			b.WriteByte('\n')
		}
	}
	if b.Len() == 0 {
		return "", nil, false, nil
	}
	return mapURL.String(), []byte(b.String()), true, nil
}
