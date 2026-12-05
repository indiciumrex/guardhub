package activescan

import (
	"bytes"
	"context"
	"fmt"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

// ---- server-side template injection ----

// SSTI: a parameter that is compiled into a server-side template, so template
// syntax in the value is evaluated. Each payload wraps an arithmetic expression
// in one engine family's delimiters around a marker, gh7s{{7*191}}x: only an
// engine that evaluates it returns gh7s1337x — the number is never sent, so a
// page that reflects the payload cannot match, and a browser-side template
// (evaluated after the response) is never seen. The control (7*193 ->
// gh7s1351x) must evaluate as well. Arithmetic only: nothing is read, written,
// fetched or slowed. Blind SSTI (no rendered output) is outside the check.
type SSTI struct{}

// ID implements Check.
func (SSTI) ID() string { return evidence.CheckActiveSsti }

// sstiPayloads: Jinja2/Twig/Nunjucks-style {{ }}, Freemarker/Mako/EL-style ${ },
// ERB/EJS-style <%= %>, and Ruby/Pug-style #{ }.
var sstiPayloads = []string{"ssti.curly", "ssti.dollar", "ssti.erb", "ssti.hash"}

var (
	sstiMark    = []byte("gh7s1337x")
	sstiControl = []byte("gh7s1351x")
)

// Run implements Check.
func (c SSTI) Run(ctx context.Context, env Env) ([]evidence.Finding, error) {
	var out []evidence.Finding
	for _, pt := range env.Points {
		base, err := env.send(ctx, active.Baseline(c.ID(), pt.URL))
		if err != nil {
			return out, err
		}
		if base == nil || bytes.Contains(base.Body, sstiMark) || bytes.Contains(base.Body, sstiControl) {
			continue
		}
		if !reflectsValue(pt, base) || redirected(pt, base) {
			continue // the rendered value has to reach the page; a redirecting point cannot show it
		}
		for _, pid := range sstiPayloads {
			p := payload(pid)
			r, err := env.send(ctx, active.Probe(c.ID(), pt.URL, pt.Param, p))
			if err != nil {
				return out, err
			}
			if r == nil || !bytes.Contains(r.Body, sstiMark) {
				continue
			}
			ctl, err := env.send(ctx, active.ControlProbe(c.ID(), pt.URL, pt.Param, p))
			if err != nil {
				return out, err
			}
			if ctl == nil || !bytes.Contains(ctl.Body, sstiControl) || bytes.Contains(ctl.Body, sstiMark) {
				continue
			}
			out = append(out, evidence.New(c.ID(), "template_injection",
				map[string]string{"path": pt.URL.Path, "param": pt.Param},
				evidence.KindHttpResponse, pt.URL.Scheme+"://"+pt.URL.Host+pt.URL.Path+"?"+pt.Param,
				fmt.Sprintf("GET %s with %s=%s -> HTTP %d containing %s (the template engine computed 7*191); %s -> %s (7*193). Arithmetic only",
					pt.URL.Path, pt.Param, p.Value, r.Status, sstiMark, p.Control, sstiControl)))
			break
		}
	}
	return out, nil
}
