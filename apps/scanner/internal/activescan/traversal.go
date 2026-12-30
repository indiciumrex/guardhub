package activescan

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

// ---- path traversal / local file inclusion ----

// Traversal: a parameter that reaches a file path lets parent-directory
// escapes read a file outside the intended directory. The signal is the exact
// root line of a Unix passwd file, or the three section headers every Windows
// win.ini has, which a normal page never returns; it must appear for the
// traversal payload, be absent from the unmodified page, and be absent for a
// harmless control value of the same shape (no escape). The payloads reach
// the file plainly, with Windows separators, through a filter that deletes
// "../" once, and through an app that decodes the value a second time.
// Read-only (a GET that discloses a world-readable file); nothing is written
// or changed.
type Traversal struct{}

// ID implements Check.
func (Traversal) ID() string { return evidence.CheckActivePathTraversal }

// passwdRe matches the root line of a Unix /etc/passwd ("root:x:0:0:..." —
// UID and GID both 0). It is deliberately strict: this exact shape does not
// occur in ordinary page content, so a match is a disclosed system file.
var passwdRe = regexp.MustCompile(`(?m)^root:[^:\r\n]{0,64}:0:0:`)

// winIniSections: the section headers of a Windows win.ini, each alone on its
// line; all three must be present.
var winIniSections = []*regexp.Regexp{
	regexp.MustCompile(`(?mi)^\[fonts\]\r?$`),
	regexp.MustCompile(`(?mi)^\[extensions\]\r?$`),
	regexp.MustCompile(`(?mi)^\[mci extensions\]\r?$`),
}

// traversalProbes pairs each payload with the file signature it reaches.
// fileOnly payloads (the filter bypasses and the Windows paths) are sent only
// where the value names a file: not a whole URL, and its last path segment
// has an extension ("report.txt", "C:\files\a.ini"). A value such as
// "https://example.com/x" or "/home" is a web address or a route (a redirect
// or fetch target), and trying every variant on it only spends the budget.
var traversalProbes = []struct {
	id       string
	sig      func([]byte) string
	fileOnly bool
}{
	{"traversal.rel", passwdSig, false},
	{"traversal.abs", passwdSig, false},
	{"traversal.strip", passwdSig, true},
	{"traversal.dblenc", passwdSig, true},
	{"traversal.win.rel", winIniSig, true},
	{"traversal.win.abs", winIniSig, true},
}

// urlValueRe: a value that is a whole URL (a scheme, or protocol-relative).
var urlValueRe = regexp.MustCompile(`(?i)^([a-z][a-z0-9+.-]*:)?//`)

// fileNameRe: a value whose last "/" or "\" segment ends in an extension.
var fileNameRe = regexp.MustCompile(`\.[A-Za-z0-9]{1,8}$`)

// namesFile reports whether v names a file (see traversalProbes).
func namesFile(v string) bool {
	if urlValueRe.MatchString(v) {
		return false
	}
	if i := strings.LastIndexAny(v, `/\`); i >= 0 {
		v = v[i+1:]
	}
	return fileNameRe.MatchString(v)
}

// passwdSig returns the passwd root line in b, or "".
func passwdSig(b []byte) string { return string(passwdRe.Find(b)) }

// winIniSig returns "[fonts] [extensions] [mci extensions]" when b holds all
// three win.ini section headers, or "".
func winIniSig(b []byte) string {
	for _, re := range winIniSections {
		if !re.Match(b) {
			return ""
		}
	}
	return "[fonts] [extensions] [mci extensions]"
}

// Run implements Check.
func (c Traversal) Run(ctx context.Context, env Env) ([]evidence.Finding, error) {
	var out []evidence.Finding
	for _, pt := range env.Points {
		if !pathShaped(pt) {
			continue // only a value that already names a file or path is read from disk
		}
		base, err := env.send(ctx, active.Baseline(c.ID(), pt.URL))
		if err != nil {
			return out, err
		}
		if base == nil {
			continue
		}
		isFile := namesFile(pt.URL.Query().Get(pt.Param))
		for _, tp := range traversalProbes {
			if tp.fileOnly && !isFile {
				continue
			}
			if tp.sig(base.Body) != "" {
				continue // the page already shows this signature unprompted: not our signal
			}
			p := payload(tp.id)
			r, err := env.send(ctx, active.Probe(c.ID(), pt.URL, pt.Param, p))
			if err != nil {
				return out, err
			}
			if r == nil {
				continue
			}
			m := tp.sig(r.Body)
			if m == "" {
				continue
			}
			// the harmless control (same payload, no directory escape) must NOT disclose it,
			// so an endpoint that always returns the file is not reported as traversal-controlled
			ctl, err := env.send(ctx, active.ControlProbe(c.ID(), pt.URL, pt.Param, p))
			if err != nil {
				return out, err
			}
			if ctl != nil && tp.sig(ctl.Body) != "" {
				continue
			}
			out = append(out, evidence.New(c.ID(), "path_traversal",
				map[string]string{"path": pt.URL.Path, "param": pt.Param},
				evidence.KindHttpResponse, pt.URL.Scheme+"://"+pt.URL.Host+pt.URL.Path+"?"+pt.Param,
				fmt.Sprintf("GET %s with %s=%s -> HTTP %d returned a system file (%q); the harmless control %q did not",
					pt.URL.Path, pt.Param, p.Value, r.Status, evidence.Truncate(m, 40), p.Control)))
			break
		}
	}
	return out, nil
}
