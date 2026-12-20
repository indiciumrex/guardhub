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
// wp-login.php belongs to open_admin, installers to default_creds, backups of
// wp-config.php to exposed_files.

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"regexp"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// CMSExposure implements the cms_exposure check.
type CMSExposure struct{}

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
	return out, nil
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
