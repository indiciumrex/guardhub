package activescan

import (
	"context"
	"fmt"
	"regexp"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

// ---- path traversal / local file inclusion ----

// Traversal: a parameter that reaches a file path lets parent-directory
// escapes read a file outside the intended directory. The signal is the exact
// first line of a Unix passwd file, which a normal page never returns; it must
// appear for the traversal payload, be absent from the unmodified page, and be
// absent for a harmless control value of the same shape (no escape). Read-only
// (a GET that discloses a world-readable file); nothing is written or changed.
type Traversal struct{}

// ID implements Check.
func (Traversal) ID() string { return evidence.CheckActivePathTraversal }

// passwdRe matches the root line of a Unix /etc/passwd ("root:x:0:0:..." —
// UID and GID both 0). It is deliberately strict: this exact shape does not
// occur in ordinary page content, so a match is a disclosed system file.
var passwdRe = regexp.MustCompile(`(?m)^root:[^:\r\n]{0,64}:0:0:`)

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
		if base == nil || passwdRe.Match(base.Body) {
			// no answer, or the page already shows the signature unprompted: not our signal
			continue
		}
		for _, pid := range []string{"traversal.rel", "traversal.abs"} {
			p := payload(pid)
			r, err := env.send(ctx, active.Probe(c.ID(), pt.URL, pt.Param, p))
			if err != nil {
				return out, err
			}
			m := passwdReMatch(r)
			if m == "" {
				continue
			}
			// the harmless control (same payload, no directory escape) must NOT disclose it,
			// so an endpoint that always returns the file is not reported as traversal-controlled
			ctl, err := env.send(ctx, active.ControlProbe(c.ID(), pt.URL, pt.Param, p))
			if err != nil {
				return out, err
			}
			if ctl != nil && passwdRe.Match(ctl.Body) {
				continue
			}
			out = append(out, evidence.New(c.ID(), "path_traversal",
				map[string]string{"path": pt.URL.Path, "param": pt.Param},
				evidence.KindHttpResponse, pt.URL.Scheme+"://"+pt.URL.Host+pt.URL.Path+"?"+pt.Param,
				fmt.Sprintf("GET %s with %s=%s -> HTTP %d returned a Unix system file (%q); the harmless control %q did not",
					pt.URL.Path, pt.Param, p.Value, r.Status, evidence.Truncate(m, 40), p.Control)))
			break
		}
	}
	return out, nil
}

// passwdReMatch returns the matched passwd line, or "" when r is nil or does
// not contain it.
func passwdReMatch(r *active.Response) string {
	if r == nil {
		return ""
	}
	if m := passwdRe.Find(r.Body); m != nil {
		return string(m)
	}
	return ""
}
