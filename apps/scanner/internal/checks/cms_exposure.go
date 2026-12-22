package checks

// cms_exposure: what a WordPress or Joomla site tells anyone who asks
// (docs/checks/cms_exposure.md). The home page (the cached GET every check
// shares) decides which system it is; only then are that system's own
// addresses requested: three for WordPress, one for Joomla, none otherwise.
//
//   - wp_users_listed: the REST API lists the authors. One entry is asked for,
//     with its public name only; the total comes from the X-WP-Total header.
//   - wp_xmlrpc_reachable: xmlrpc.php answers with WordPress' own text.
//   - wp_debug_log_exposed: wp-content/debug.log is served.
//   - cms_version_disclosed: the exact version, from WordPress' generator tag
//     or Joomla's public manifest.
//
//   - wp_core_vulnerable, wp_plugin_vulnerable, wp_theme_vulnerable: a
//     WordPress core, plugin or theme version GuardHub is CERTAIN of, listed
//     as affected by an OSV record (CVE list). Only the ecosystem, the public
//     slug and the version are sent to OSV, never the site. Plugins and themes
//     are read only from the home page's own asset addresses (no guessing of
//     names); a plugin's version needs two sources that agree (its readme's
//     Stable tag and the ?ver= of its assets), a theme's comes from its
//     style.css header, which is what WordPress itself reads.
//
// wp-login.php belongs to open_admin, installers to default_creds, backups of
// wp-config.php to exposed_files.

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/deps"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// CMSExposure implements the cms_exposure check.
type CMSExposure struct {
	OSV *deps.OSV // vulnerability lookup for WordPress core, plugins and themes
}

// ID implements Check.
func (CMSExposure) ID() string { return evidence.CheckCmsExposure }

const (
	wpUsersPath  = "/?rest_route=/wp/v2/users&per_page=1&_fields=slug" // works with every permalink setting
	wpXMLRPCPath = "/xmlrpc.php"
	wpLogPath    = "/wp-content/debug.log"
	joomlaPath   = "/administrator/manifests/files/joomla.xml"
)

var (
	metaTagRe     = regexp.MustCompile(`(?i)<meta\s[^>]*>`)
	metaNameGenRe = regexp.MustCompile(`(?i)\sname\s*=\s*["']?generator["'\s/>]`)
	genContentRe  = regexp.MustCompile(`(?i)\scontent\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	wpVersionRe   = regexp.MustCompile(`^WordPress (\d+\.\d+(?:\.\d+)?)$`)
	wpMarkRe      = regexp.MustCompile(`(?i)(?:src|href)\s*=\s*["'][^"']*/wp-(?:content|includes)/|rel\s*=\s*["']https://api\.w\.org/["']`)
	// a line PHP writes to its error log, as WP_DEBUG_LOG configures it
	phpLogLineRe = regexp.MustCompile(`(?m)^\[(\d{2}-[A-Z][a-z]{2}-\d{4}) \d{2}:\d{2}:\d{2} [A-Za-z_/+:\-0-9]+\] \S`)
	versionRe    = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	// an asset address under a plugin's or theme's own folder, with WordPress' ?ver=
	wpAssetRe   = regexp.MustCompile(`(?i)(?:src|href)\s*=\s*["']([^"'<>\s]{1,500})["']`)
	wpPartRe    = regexp.MustCompile(`^/wp-content/(plugins|themes)/([a-z0-9][a-z0-9_-]{0,79})/`)
	wpVerRe     = regexp.MustCompile(`^[0-9][0-9.]{0,30}$`)
	readmeHead  = regexp.MustCompile(`(?m)\A\s*===\s*\S[^\n]*===\s*$`)
	stableRe    = regexp.MustCompile(`(?mi)^\s*Stable tag:\s*(\S+)\s*$`)
	themeNameRe = regexp.MustCompile(`(?mi)^[ \t*]*Theme Name:\s*\S`)
	themeVerRe  = regexp.MustCompile(`(?mi)^[ \t*]*Version:\s*([0-9][0-9.]*)\s*$`)
)

const (
	wpMaxPlugins = 8 // readme.txt files read per scan
	wpMaxThemes  = 2 // style.css files read (a child theme and its parent)
)

// generators returns the content of the page's generator tags.
func generators(body []byte) []string {
	var out []string
	for _, tag := range metaTagRe.FindAll(body, 200) {
		if !metaNameGenRe.Match(tag) {
			continue
		}
		if m := genContentRe.FindSubmatch(tag); m != nil {
			out = append(out, strings.TrimSpace(string(m[1])+string(m[2])))
		}
	}
	return out
}

// Run implements Check.
func (c CMSExposure) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	f := newFetcher(t)
	root, err := f.get(ctx, "/")
	if err != nil {
		return nil, err
	}
	if root == nil || root.StatusCode != 200 || root.RedirectRefused || !isHTMLDocument(root) {
		return nil, f.done()
	}
	var out []evidence.Finding
	wordpress, joomla := wpMarkRe.Match(root.Body), false
	for _, g := range generators(root.Body) {
		if m := wpVersionRe.FindStringSubmatch(g); m != nil && len(out) == 0 {
			out = append(out, c.version("WordPress", m[1], root, `<meta name="generator" content="`+g+`">`))
		}
		wordpress = wordpress || strings.HasPrefix(g, "WordPress")
		joomla = joomla || strings.HasPrefix(g, "Joomla!")
	}
	type ask struct {
		path  string
		judge func(*probe.Response) (evidence.Finding, bool)
	}
	var asks []ask
	if wordpress {
		asks = append(asks, ask{wpUsersPath, c.users}, ask{wpXMLRPCPath, c.xmlrpc}, ask{wpLogPath, c.debugLog})
	}
	if joomla {
		asks = append(asks, ask{joomlaPath, c.joomlaVersion})
	}
	for _, a := range asks {
		resp, err := f.get(ctx, a.path)
		if err != nil {
			return out, err
		}
		if resp == nil || resp.RedirectRefused {
			continue
		}
		if finding, ok := a.judge(resp); ok {
			out = append(out, finding)
		}
	}
	if !wordpress {
		return out, nil
	}
	parts, err := c.components(ctx, f, root)
	if err != nil {
		return out, err
	}
	for _, g := range generators(root.Body) {
		if m := wpVersionRe.FindStringSubmatch(g); m != nil {
			parts = append([]wpPart{{
				pkg: deps.Package{Ecosystem: deps.EcosystemWPCore, Name: "wordpress", Version: m[1]}, at: root.URL.String(),
				how: `home page: <meta name="generator" content="` + g + `">`,
			}}, parts...)
			break
		}
	}
	vulns, err := c.vulnerable(ctx, parts)
	return append(out, vulns...), err
}

// wpPart is a WordPress core, plugin or theme at a certain version.
type wpPart struct {
	pkg deps.Package
	at  string // the address that proved the version (finding location)
	how string // evidence: where the version came from
}

// components reads the plugins and themes the home page's own assets come
// from, and keeps those whose version is certain.
func (c CMSExposure) components(ctx context.Context, f *fetcher, root *probe.Response) ([]wpPart, error) {
	vers := map[string]map[string]string{} // "plugins/<slug>" -> ?ver= value -> asset address
	var order []string
	body := strings.NewReplacer("&#038;", "&", "&amp;", "&").Replace(string(root.Body))
	for _, m := range wpAssetRe.FindAllStringSubmatch(body, 2000) {
		u, err := root.URL.Parse(m[1])
		if err != nil || u.Scheme != root.URL.Scheme || !strings.EqualFold(u.Host, root.URL.Host) {
			continue // only the site's own files
		}
		pm := wpPartRe.FindStringSubmatch(u.Path)
		if pm == nil {
			continue
		}
		key := pm[1] + "/" + pm[2]
		if vers[key] == nil {
			vers[key] = map[string]string{}
			order = append(order, key)
		}
		if v := u.Query().Get("ver"); wpVerRe.MatchString(v) {
			if _, dup := vers[key][v]; !dup {
				vers[key][v] = u.Path
			}
		}
	}
	var out []wpPart
	plugins, themes := 0, 0
	for _, key := range order {
		kind, slug, _ := strings.Cut(key, "/")
		if kind == "plugins" {
			if len(vers[key]) == 0 || plugins == wpMaxPlugins {
				continue // no ?ver= on its assets: one source only, never enough
			}
			plugins++
			p, err := c.plugin(ctx, f, slug, vers[key])
			if err != nil {
				return out, err
			}
			if p != nil {
				out = append(out, *p)
			}
			continue
		}
		if themes == wpMaxThemes {
			continue
		}
		themes++
		p, err := c.theme(ctx, f, slug)
		if err != nil {
			return out, err
		}
		if p != nil {
			out = append(out, *p)
		}
	}
	return out, nil
}

// plugin: readme.txt's Stable tag, confirmed by the ?ver= of the plugin's own assets.
func (c CMSExposure) plugin(ctx context.Context, f *fetcher, slug string, vers map[string]string) (*wpPart, error) {
	path := "/wp-content/plugins/" + slug + "/readme.txt"
	r, err := f.get(ctx, path)
	if err != nil || r == nil || r.RedirectRefused || r.StatusCode != 200 || looksLikeHTML(r.Body) ||
		strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "html") || !readmeHead.Match(r.Body) {
		return nil, err
	}
	m := stableRe.FindSubmatch(r.Body)
	if m == nil {
		return nil, nil
	}
	tag := string(m[1])
	asset, ok := vers[tag]
	if _, parses := deps.Compare(deps.EcosystemWPPlugin, tag, tag); !ok || !parses {
		return nil, nil // the two sources disagree, or "trunk": not certain
	}
	return &wpPart{
		pkg: deps.Package{Ecosystem: deps.EcosystemWPPlugin, Name: slug, Version: tag}, at: r.URL.String(),
		how: fmt.Sprintf("GET %s -> HTTP 200, Stable tag: %s\nhome page loads %s?ver=%s", path, tag, asset, tag),
	}, nil
}

// theme: the Version in style.css's header, as WordPress itself reads it.
func (c CMSExposure) theme(ctx context.Context, f *fetcher, slug string) (*wpPart, error) {
	path := "/wp-content/themes/" + slug + "/style.css"
	r, err := f.get(ctx, path)
	if err != nil || r == nil || r.RedirectRefused || r.StatusCode != 200 || looksLikeHTML(r.Body) ||
		strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "html") {
		return nil, err
	}
	head := r.Body
	if end := strings.Index(string(head), "*/"); end > 0 && strings.HasPrefix(strings.TrimSpace(string(head)), "/*") {
		head = head[:end]
	} else {
		return nil, nil // no header comment first: not a theme's style.css
	}
	m := themeVerRe.FindSubmatch(head)
	if !themeNameRe.Match(head) || m == nil {
		return nil, nil
	}
	ver := string(m[1])
	if _, ok := deps.Compare(deps.EcosystemWPTheme, ver, ver); !ok {
		return nil, nil
	}
	return &wpPart{
		pkg: deps.Package{Ecosystem: deps.EcosystemWPTheme, Name: slug, Version: ver}, at: r.URL.String(),
		how: fmt.Sprintf("GET %s -> HTTP 200, style.css header Version: %s", path, ver),
	}, nil
}

// vulnerable asks OSV for each part's records and keeps those that list its
// exact version (decided here: OSV does not match WordPress versions).
func (c CMSExposure) vulnerable(ctx context.Context, parts []wpPart) ([]evidence.Finding, error) {
	if len(parts) == 0 {
		return nil, nil
	}
	if c.OSV == nil {
		return nil, errors.New("cms_exposure: no OSV client configured")
	}
	// every record of each package (no version: OSV does not match these);
	// core is asked under both of its ecosystem names
	var pkgs []deps.Package
	owner := []int{}
	for i, p := range parts {
		pkgs = append(pkgs, deps.Package{Ecosystem: p.pkg.Ecosystem, Name: p.pkg.Name})
		owner = append(owner, i)
		if p.pkg.Ecosystem == deps.EcosystemWPCore {
			pkgs = append(pkgs, deps.Package{Ecosystem: deps.EcosystemWPLegacy, Name: p.pkg.Name})
			owner = append(owner, i)
		}
	}
	found, err := c.OSV.Matches(ctx, pkgs)
	if err != nil {
		return nil, err
	}
	matches := make([][]string, len(parts))
	var ids []string
	for q, m := range found {
		for _, id := range m {
			if !slices.Contains(matches[owner[q]], id) {
				matches[owner[q]] = append(matches[owner[q]], id)
				ids = append(ids, id)
			}
		}
	}
	records, err := c.OSV.Vulns(ctx, ids)
	if err != nil && !errors.Is(err, deps.ErrTooManyAdvisories) {
		return nil, err
	}
	runErr := err
	var out []evidence.Finding
	for i, p := range parts {
		var hit []*deps.Vuln
		complete := true
		for _, id := range matches[i] {
			r, ok := records[id]
			if !ok {
				complete = false
				break
			}
			if affected, known := deps.Affects(p.pkg, r); known && affected {
				hit = append(hit, r)
			}
		}
		if !complete || len(hit) == 0 {
			continue // over the advisory cap, or no record lists this version
		}
		if v, ok := deps.Assess(p.pkg, hit); ok {
			out = append(out, c.vulnFinding(p, v))
		}
	}
	return out, runErr
}

func (c CMSExposure) vulnFinding(p wpPart, v deps.Verdict) evidence.Finding {
	ids := v.IDs()
	shown := ids
	if len(shown) > maxAdvisoryIDs {
		shown = append(append([]string(nil), ids[:maxAdvisoryIDs]...), fmt.Sprintf("+%d", len(ids)-maxAdvisoryIDs))
	}
	fixed := v.Fixed
	if fixed == "" {
		fixed = "-"
	}
	var b strings.Builder
	b.WriteString(p.how + "\n")
	fmt.Fprintf(&b, "OSV, %s %s@%s:\n", p.pkg.Ecosystem, p.pkg.Name, p.pkg.Version)
	issues := append([]deps.Issue(nil), v.Issues...)
	sort.SliceStable(issues, func(a, b int) bool { return issues[a].Rating > issues[b].Rating })
	for i, is := range issues {
		if i == 20 {
			fmt.Fprintf(&b, "+%d more\n", len(issues)-20)
			break
		}
		fix := is.Fixed
		if fix == "" {
			fix = "no fixed version"
		}
		fmt.Fprintf(&b, "%s: %s, fixed in %s\n", is.ID, ratingLabel(is.Rating), fix)
	}
	key, params := "wp_plugin_vulnerable", map[string]string{"plugin": p.pkg.Name}
	switch p.pkg.Ecosystem {
	case deps.EcosystemWPCore:
		key, params = "wp_core_vulnerable", map[string]string{}
	case deps.EcosystemWPTheme:
		key, params = "wp_theme_vulnerable", map[string]string{"theme": p.pkg.Name}
	}
	params["version"] = p.pkg.Version
	params["advisories"] = strings.Join(shown, ", ")
	params["count"] = fmt.Sprint(len(ids))
	params["fixed_version"] = fixed
	return evidence.New(c.ID(), key, params, evidence.KindHttpResponse, p.at, strings.TrimRight(b.String(), "\n"))
}

func (c CMSExposure) version(product, version string, r *probe.Response, proof string) evidence.Finding {
	return evidence.New(c.ID(), "cms_version_disclosed", map[string]string{"product": product, "version": version},
		evidence.KindHttpResponse, r.URL.String(), proof)
}

// users: a JSON list whose entries carry the one field asked for.
func (c CMSExposure) users(r *probe.Response) (evidence.Finding, bool) {
	var list []struct {
		Slug string `json:"slug"`
	}
	if r.StatusCode != 200 || !isJSON(r) || json.Unmarshal(r.Body, &list) != nil || len(list) == 0 || list[0].Slug == "" {
		return evidence.Finding{}, false
	}
	total := r.Header.Get("X-WP-Total")
	if !regexp.MustCompile(`^[1-9]\d{0,8}$`).MatchString(total) {
		return evidence.Finding{}, false // not WordPress' own answer
	}
	return evidence.New(c.ID(), "wp_users_listed", map[string]string{"count": total},
		evidence.KindHttpResponse, r.URL.String(),
		"HTTP 200, X-WP-Total: "+total+"\nFirst entry: "+evidence.MaskSecret(list[0].Slug)), true
}

// xmlrpc: WordPress answers a GET with 405 and one fixed sentence.
func (c CMSExposure) xmlrpc(r *probe.Response) (evidence.Finding, bool) {
	const says = "XML-RPC server accepts POST requests only."
	if r.StatusCode != 405 || strings.TrimSpace(string(r.Body)) != says {
		return evidence.Finding{}, false
	}
	return evidence.New(c.ID(), "wp_xmlrpc_reachable", map[string]string{"path": wpXMLRPCPath},
		evidence.KindHttpResponse, r.URL.String(), "HTTP 405: "+says), true
}

// debugLog: a text file with PHP's log lines. Its content is never kept.
func (c CMSExposure) debugLog(r *probe.Response) (evidence.Finding, bool) {
	if r.StatusCode != 200 || looksLikeHTML(r.Body) || strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "html") {
		return evidence.Finding{}, false
	}
	m := phpLogLineRe.FindSubmatch(r.Body)
	if m == nil {
		return evidence.Finding{}, false
	}
	return evidence.New(c.ID(), "wp_debug_log_exposed", map[string]string{"path": wpLogPath},
		evidence.KindHttpResponse, r.URL.String(), "HTTP 200, a PHP error log; first entry dated "+string(m[1])+" (content not kept)"), true
}

// joomlaVersion: the manifest of Joomla's own file package.
func (c CMSExposure) joomlaVersion(r *probe.Response) (evidence.Finding, bool) {
	var m struct {
		XMLName xml.Name `xml:"extension"`
		Name    string   `xml:"name"`
		Version string   `xml:"version"`
	}
	if r.StatusCode != 200 || xml.Unmarshal(r.Body, &m) != nil || m.Name != "files_joomla" || !versionRe.MatchString(m.Version) {
		return evidence.Finding{}, false
	}
	return c.version("Joomla", m.Version, r, "HTTP 200, manifest of files_joomla: <version>"+m.Version+"</version>"), true
}
