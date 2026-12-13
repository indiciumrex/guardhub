package checks

// exposed_files (ADR-0007): forgotten files a web server hands to anyone,
// beyond exposed_env's secret files. A fixed list of well-known paths (no
// brute force, no wordlists), every hit confirmed by the file's CONTENT, never
// by the status code, and never equal to the site's answer for a path that
// does not exist (soft-404 baseline).
//
//   - database_dump_exposed: an SQL dump WITH DATA rows (INSERT INTO / COPY
//     ... FROM stdin), plain or gzip-compressed. Schema-only dumps are not
//     reported.
//   - source_backup_exposed: an editor/backup copy of PHP source (.bak, ~,
//     .save, .old) served as source: it starts with "<?php".
//   - archive_backup_exposed: a site archive (zip or gzip/tar.gz magic bytes)
//     at a backup path.
//   - ds_store_exposed: a macOS .DS_Store file (lists the folder's files).
//   - source_map_exposed: a same-origin JavaScript source map (from the home
//     page's first scripts, by its reference or, without one, at the script's
//     address + ".map") that embeds the original source (sourcesContent); a map
//     larger than the read cap is judged on what was read.
//   - default_page_exposed: the home page is a web server's stock welcome page.
//   - vcs_metadata_exposed: a Subversion working-copy database (.svn/wc.db, the
//     SQLite signature) or a Mercurial repository requirements file
//     (.hg/requires, its format keywords). Git stays with exposed_env.
//   - api_docs_exposed: an OpenAPI/Swagger specification (its "openapi"/"swagger"
//     JSON key) or a Swagger-UI / ReDoc HTML page (its bundle marker).
//   - ci_config_exposed: a CI/CD pipeline file (GitLab, Travis, CircleCI,
//     Jenkins, Bitbucket), each confirmed by keywords unique to that system.
//   - phpinfo_exposed: the HTML output of phpinfo() (its title / PHP Version +
//     Zend Engine markers), not merely a page that mentions PHP.
//
// Bodies are read up to the probe's cap (256 KiB); evidence never contains
// file contents beyond names (tables, defined constants, source file names).

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// ExposedFiles implements the exposed_files check.
type ExposedFiles struct{}

// ID implements Check.
func (ExposedFiles) ID() string { return evidence.CheckExposedFiles }

var (
	dumpPaths    = []string{"/backup.sql", "/dump.sql", "/db.sql", "/database.sql", "/backup.sql.gz", "/db.sql.gz"}
	sourceBackup = []string{"/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.save", "/wp-config.php.old", "/config.php.bak", "/index.php.bak", "/index.php~"}
	archivePaths = []string{"/backup.zip", "/backup.tar.gz", "/site.zip", "/www.zip"}

	// apiDocPaths: well-known OpenAPI/Swagger spec and UI locations.
	apiDocPaths = []string{"/swagger.json", "/openapi.json", "/api-docs", "/swagger-ui.html"}

	// ciConfigPaths maps a CI/CD file to the matcher that recognises it. Each
	// matcher needs keywords unique to that system, never the 200 alone.
	ciConfigPaths = []struct {
		path  string
		match func([]byte) bool
	}{
		{"/.gitlab-ci.yml", isGitLabCI},
		{"/.travis.yml", isTravisCI},
		{"/.circleci/config.yml", isCircleCI},
		{"/Jenkinsfile", isJenkinsfile},
		{"/bitbucket-pipelines.yml", isBitbucketCI},
	}

	// phpinfoPaths: common phpinfo() drop files.
	phpinfoPaths = []string{"/phpinfo.php", "/info.php"}

	dumpHeaderRe  = regexp.MustCompile(`(?im)^-- (?:MySQL|MariaDB) dump|^-- PostgreSQL database dump|^\s*CREATE TABLE\b`)
	dumpDataRe    = regexp.MustCompile(`(?im)^\s*INSERT INTO\b|^\s*COPY\s+\S+.*\bFROM stdin;`)
	createTableRe = regexp.MustCompile(`(?im)^\s*CREATE TABLE\s+(?:IF NOT EXISTS\s+)?[` + "`" + `"]?([A-Za-z0-9_.]+)`)
	insertLineRe  = regexp.MustCompile(`(?im)^\s*INSERT INTO\b`)
	phpDefineRe   = regexp.MustCompile(`define\(\s*['"]([A-Z0-9_]+)['"]`)
	scriptSrcRe   = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']`)
	sourceMapRe   = regexp.MustCompile(`(?m)^[ \t]*//[#@] sourceMappingURL=([^\s'"]+)\s*$`)
	dsStoreMagic  = []byte("\x00\x00\x00\x01Bud1")
	sqliteMagic   = []byte("SQLite format 3\x00")

	// openAPIVersionRe: an OpenAPI 3.x ("3.0.1") or Swagger 2.x ("2.0") version.
	openAPIVersionRe = regexp.MustCompile(`^[23]\.\d`)

	// phpinfoTitleRe: the <title> of phpinfo() output.
	phpinfoTitleRe = regexp.MustCompile(`(?i)<title>\s*phpinfo\(\)`)

	// Per-CI matchers: each needs tokens unique to that system.
	gitlabStagesRe   = regexp.MustCompile(`(?m)^\s*(?:stages|before_script|after_script)\s*:`)
	gitlabScriptRe   = regexp.MustCompile(`(?m)^\s+script\s*:`)
	travisLangRe     = regexp.MustCompile(`(?m)^language\s*:`)
	travisKeyRe      = regexp.MustCompile(`(?m)^\s*(?:dist|jobs|matrix|install|script|before_install|addons)\s*:`)
	circleVersionRe  = regexp.MustCompile(`(?m)^version\s*:`)
	circleJobsRe     = regexp.MustCompile(`(?m)^jobs\s*:`)
	circleFlowRe     = regexp.MustCompile(`(?m)^(?:workflows|orbs)\s*:`)
	jenkinsPipeRe    = regexp.MustCompile(`pipeline\s*\{`)
	jenkinsStagesRe  = regexp.MustCompile(`stages\s*\{`)
	jenkinsNodeRe    = regexp.MustCompile(`node\s*(?:\([^)]*\)\s*)?\{`)
	jenkinsStageRe   = regexp.MustCompile(`stage\s*\(`)
	bitbucketPipeRe  = regexp.MustCompile(`(?m)^pipelines\s*:`)
	bitbucketStepRe  = regexp.MustCompile(`(?m)^\s*-?\s*step\s*:`)
	hgRequirementsRe = regexp.MustCompile(`(?m)^(?:revlogv1|revlogv2|dotencode|fncache|generaldelta|sparserevlog|treemanifest|store|share-safe|revlog-compression-zstd|persistent-nodemap|exp-sparse|manifestv2|lz4revlog)$`)
	hgTokenLineRe    = regexp.MustCompile(`^[a-z][a-z0-9._-]*$`)

	// defaultPages: stock welcome pages of web servers (exact markers of the
	// pages the packages install).
	defaultPages = []struct{ server, marker string }{
		{"nginx", "<title>Welcome to nginx!</title>"},
		{"Apache (Ubuntu)", "<title>Apache2 Ubuntu Default Page: It works</title>"},
		{"Apache (Debian)", "<title>Apache2 Debian Default Page: It works</title>"},
		{"Apache", "<html><body><h1>It works!</h1></body></html>"},
		{"Apache (RHEL/CentOS/Fedora)", "<title>Test Page for the Apache HTTP Server"},
		{"Apache (RHEL/CentOS/Fedora)", "<title>HTTP Server Test Page powered by"},
		{"IIS", "<title>IIS Windows Server</title>"},
		{"Caddy", "<title>Caddy works!</title>"},
	}
)

const maxScripts = 3

// Run implements Check.
func (c ExposedFiles) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	f := newFetcher(t)
	base, err := f.baseline(ctx)
	if err != nil {
		return nil, err
	}
	var out []evidence.Finding
	add := func(key string, params map[string]string, path, payload string) {
		out = append(out, evidence.New(c.ID(), key, params, evidence.KindHttpResponse, t.URL(path), payload))
	}
	hit := func(resp *probe.Response) bool {
		return resp != nil && resp.StatusCode == 200 && len(resp.Body) > 0 && !resp.RedirectRefused && !sameAsBaseline(resp, base)
	}

	for _, p := range dumpPaths {
		resp, err := f.get(ctx, p)
		if err != nil {
			return out, err
		}
		if !hit(resp) {
			continue
		}
		if payload, ok := sqlDump(resp.Body, strings.HasSuffix(p, ".gz")); ok {
			add("database_dump_exposed", map[string]string{"path": p}, p, payload)
		}
	}
	for _, p := range sourceBackup {
		resp, err := f.get(ctx, p)
		if err != nil {
			return out, err
		}
		if hit(resp) && isPHPSource(resp.Body) {
			add("source_backup_exposed", map[string]string{"path": p}, p, phpPayload(p, resp))
		}
	}
	for _, p := range archivePaths {
		resp, err := f.get(ctx, p)
		if err != nil {
			return out, err
		}
		if !hit(resp) {
			continue
		}
		if kind := archiveKind(resp.Body); kind != "" {
			add("archive_backup_exposed", map[string]string{"path": p}, p,
				fmt.Sprintf("GET %s -> HTTP 200, %s, first bytes are the %s signature (%s)", p, sizeText(resp), kind, resp.Header.Get("Content-Type")))
		}
	}
	if resp, err := f.get(ctx, "/.DS_Store"); err != nil {
		return out, err
	} else if hit(resp) && bytes.HasPrefix(resp.Body, dsStoreMagic) {
		add("ds_store_exposed", map[string]string{"path": "/.DS_Store"}, "/.DS_Store",
			"GET /.DS_Store -> HTTP 200, "+sizeText(resp)+", starts with the .DS_Store signature (\\x00\\x00\\x00\\x01Bud1)")
	}

	// Version control: Subversion working copy and Mercurial repository
	// metadata (git stays with exposed_env, which probes .git/HEAD|config|index).
	if resp, err := f.get(ctx, "/.svn/wc.db"); err != nil {
		return out, err
	} else if hit(resp) && bytes.HasPrefix(resp.Body, sqliteMagic) {
		add("vcs_metadata_exposed", map[string]string{"path": "/.svn/wc.db", "system": "Subversion"}, "/.svn/wc.db",
			"GET /.svn/wc.db -> HTTP 200, "+sizeText(resp)+", starts with the SQLite 3 signature: a Subversion working-copy database.")
	}
	if resp, err := f.get(ctx, "/.hg/requires"); err != nil {
		return out, err
	} else if hit(resp) && isHgRequires(resp.Body) {
		add("vcs_metadata_exposed", map[string]string{"path": "/.hg/requires", "system": "Mercurial"}, "/.hg/requires",
			"GET /.hg/requires -> HTTP 200, "+sizeText(resp)+", Mercurial repository format requirements.")
	}

	// API documentation: an OpenAPI/Swagger specification or its HTML UI.
	for _, p := range apiDocPaths {
		resp, err := f.get(ctx, p)
		if err != nil {
			return out, err
		}
		if !hit(resp) {
			continue
		}
		if kind := apiDocKind(resp.Body); kind != "" {
			add("api_docs_exposed", map[string]string{"path": p}, p,
				fmt.Sprintf("GET %s -> HTTP 200, %s, %s.", p, sizeText(resp), kind))
		}
	}

	// CI/CD pipeline configuration files.
	for _, c := range ciConfigPaths {
		resp, err := f.get(ctx, c.path)
		if err != nil {
			return out, err
		}
		if hit(resp) && !looksLikeHTML(resp.Body) && c.match(resp.Body) {
			add("ci_config_exposed", map[string]string{"path": c.path}, c.path,
				fmt.Sprintf("GET %s -> HTTP 200, %s, keywords characteristic of a CI/CD pipeline file.", c.path, sizeText(resp)))
		}
	}

	// phpinfo() output.
	for _, p := range phpinfoPaths {
		resp, err := f.get(ctx, p)
		if err != nil {
			return out, err
		}
		if hit(resp) && isPHPInfo(resp.Body) {
			add("phpinfo_exposed", map[string]string{"path": p}, p,
				fmt.Sprintf("GET %s -> HTTP 200, %s, the phpinfo() output signature (title / \"PHP Version\" + \"Zend Engine\"). No values are stored.", p, sizeText(resp)))
		}
	}

	root, err := f.get(ctx, "/")
	if err != nil {
		return out, err
	}
	if root != nil && root.StatusCode == 200 && !root.RedirectRefused {
		for _, d := range defaultPages {
			if bytes.Contains(root.Body, []byte(d.marker)) {
				add("default_page_exposed", map[string]string{"server": d.server}, "/",
					fmt.Sprintf("GET / -> HTTP 200, title %q\nThe page is %s's stock welcome page.", pageTitle(root.Body), d.server))
				break
			}
		}
		found, err := c.sourceMaps(ctx, f, root, base)
		if err != nil {
			return out, err
		}
		out = append(out, found...)
	}
	return out, f.done()
}

// sqlDump confirms an SQL dump with data rows and describes it without data.
func sqlDump(body []byte, gz bool) (string, bool) {
	text := body
	how := "plain text"
	if gz {
		if len(body) < 2 || body[0] != 0x1f || body[1] != 0x8b {
			return "", false
		}
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return "", false
		}
		text, _ = io.ReadAll(io.LimitReader(zr, 256<<10)) // a truncated download is fine
		how = "gzip-compressed"
	}
	if !dumpHeaderRe.Match(text) || !dumpDataRe.Match(text) {
		return "", false
	}
	var tables []string
	for _, m := range createTableRe.FindAllSubmatch(text, 20) {
		tables = append(tables, string(m[1]))
	}
	return fmt.Sprintf("SQL dump (%s) with data rows: %d INSERT statements in the first %d KiB read; tables: %s\n(No row data is stored as evidence.)",
		how, len(insertLineRe.FindAll(text, -1)), len(text)>>10, evidence.Truncate(strings.Join(tables, ", "), 300)), true
}

// isPHPSource: the body is PHP source code, not the output of running it.
func isPHPSource(body []byte) bool {
	b := bytes.TrimLeft(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")), " \t\r\n")
	return bytes.HasPrefix(b, []byte("<?php"))
}

func phpPayload(p string, resp *probe.Response) string {
	var names []string
	for _, m := range phpDefineRe.FindAllSubmatch(resp.Body, 30) {
		names = append(names, string(m[1]))
	}
	defs := "none"
	if len(names) > 0 {
		defs = strings.Join(names, ", ")
	}
	return fmt.Sprintf("GET %s -> HTTP 200, %s, %d lines of PHP source starting with <?php\nConstants defined (names only, values never stored): %s",
		p, sizeText(resp), bytes.Count(resp.Body, []byte("\n"))+1, evidence.Truncate(defs, 400))
}

func archiveKind(body []byte) string {
	switch {
	case bytes.HasPrefix(body, []byte("PK\x03\x04")):
		return "ZIP"
	case len(body) > 2 && body[0] == 0x1f && body[1] == 0x8b:
		return "gzip"
	}
	return ""
}

// isHgRequires reports whether body is a Mercurial .hg/requires file: short
// lowercase format tokens, one per line, with at least one known requirement.
// (A served HTML page or arbitrary text does not qualify.)
func isHgRequires(body []byte) bool {
	if looksLikeHTML(body) || !hgRequirementsRe.Match(body) {
		return false
	}
	for _, l := range strings.Split(string(body), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !hgTokenLineRe.MatchString(l) {
			return false
		}
	}
	return true
}

// apiDocKind confirms an OpenAPI/Swagger artefact and names it, or returns "".
// A JSON specification must carry the "openapi"/"swagger" version key with a
// recognised version; an HTML page must carry a Swagger-UI or ReDoc marker.
func apiDocKind(body []byte) string {
	var spec struct {
		OpenAPI string `json:"openapi"`
		Swagger string `json:"swagger"`
	}
	if json.Unmarshal(body, &spec) == nil {
		if openAPIVersionRe.MatchString(spec.OpenAPI) {
			return "an OpenAPI " + spec.OpenAPI + " specification"
		}
		if openAPIVersionRe.MatchString(spec.Swagger) {
			return "a Swagger " + spec.Swagger + " specification"
		}
	}
	switch {
	case containsFold(body, "SwaggerUIBundle(") || containsFold(body, "swagger-ui-bundle"):
		return "a Swagger UI page"
	case containsFold(body, "redoc.standalone.js") || containsFold(body, "<redoc "):
		return "a ReDoc API documentation page"
	}
	return ""
}

// isPHPInfo reports whether body is the HTML output of phpinfo(): its title,
// or the "PHP Version" + "Zend Engine" markers every phpinfo page carries.
// A page that merely mentions PHP is not reported.
func isPHPInfo(body []byte) bool {
	return phpinfoTitleRe.Match(body) ||
		(containsFold(body, "PHP Version") && containsFold(body, "Zend Engine"))
}

// isGitLabCI: a GitLab CI file has `stages:`/`before_script:` or a job `script:`.
func isGitLabCI(b []byte) bool { return gitlabStagesRe.Match(b) || gitlabScriptRe.Match(b) }

// isTravisCI: a Travis file has a top-level `language:` and a Travis section key.
func isTravisCI(b []byte) bool { return travisLangRe.Match(b) && travisKeyRe.Match(b) }

// isCircleCI: a CircleCI config has `version:`, `jobs:` and `workflows:`/`orbs:`.
func isCircleCI(b []byte) bool {
	return circleVersionRe.Match(b) && circleJobsRe.Match(b) && circleFlowRe.Match(b)
}

// isJenkinsfile: a declarative (`pipeline {` + `stages {`) or scripted
// (`node {` + `stage(`) Jenkins pipeline.
func isJenkinsfile(b []byte) bool {
	return (jenkinsPipeRe.Match(b) && jenkinsStagesRe.Match(b)) || (jenkinsNodeRe.Match(b) && jenkinsStageRe.Match(b))
}

// isBitbucketCI: a Bitbucket Pipelines file has `pipelines:` and a `step:`.
func isBitbucketCI(b []byte) bool { return bitbucketPipeRe.Match(b) && bitbucketStepRe.Match(b) }

func sizeText(resp *probe.Response) string {
	if n := resp.Header.Get("Content-Length"); n != "" {
		return n + " bytes"
	}
	s := strconv.Itoa(len(resp.Body)) + " bytes"
	if resp.Truncated {
		s += "+ (read capped)"
	}
	return s
}

// sourceMaps follows the home page's first same-origin scripts to their source
// maps and reports maps that embed the original source. A script without a
// reference (no SourceMap header, no sourceMappingURL comment) is tried at its
// own address plus ".map", the name every bundler writes, judged by the same
// content rules and the soft-404 baseline.
func (c ExposedFiles) sourceMaps(ctx context.Context, f *fetcher, root, base *probe.Response) ([]evidence.Finding, error) {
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
		mresp, err := f.getURL(ctx, mapURL.String())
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
		out = append(out, evidence.New(c.ID(), "source_map_exposed",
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

// sameOrigin resolves ref against base and keeps it only on the same origin.
func sameOrigin(base *url.URL, ref string) (*url.URL, bool) {
	u, err := base.Parse(strings.TrimSpace(ref))
	if err != nil || u.Scheme != base.Scheme || !strings.EqualFold(u.Host, base.Host) {
		return nil, false
	}
	u.Fragment = ""
	return u, true
}
