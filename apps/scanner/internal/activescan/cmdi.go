package activescan

import (
	"bytes"
	"context"
	"fmt"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

// ---- OS command injection ----

// CmdI: a parameter that reaches a shell. Feedback-based only (ADR-0008 §5
// forbids delays): each payload asks the shell to echo a marker containing an
// arithmetic expression, gh7c$((7*191))x. Only a shell that evaluates the
// input turns it into gh7c1337x — the number 1337 is never sent, so a page that
// merely reflects the payload cannot match. The control is the same payload
// with another multiplier (7*193 -> gh7c1351x): it must evaluate too, so the
// answer provably tracks what was sent rather than a fixed string. The only
// command any payload runs is echo; nothing is read, written or slowed.
type CmdI struct{}

// ID implements Check.
func (CmdI) ID() string { return evidence.CheckActiveCmdi }

// cmdiPayloads are tried in order for each point: break out with a pipe, with
// command substitution (also expands inside double quotes), with a background
// separator, with a newline, and with backticks.
var cmdiPayloads = []string{"cmdi.pipe", "cmdi.subst", "cmdi.amp", "cmdi.nl", "cmdi.backtick"}

var (
	cmdiMark    = []byte("gh7c1337x") // 7*191 evaluated
	cmdiControl = []byte("gh7c1351x") // 7*193 evaluated
)

// Run implements Check.
func (c CmdI) Run(ctx context.Context, env Env) ([]evidence.Finding, error) {
	var out []evidence.Finding
	for _, pt := range env.Points {
		base, err := env.send(ctx, active.Baseline(c.ID(), pt.URL))
		if err != nil {
			return out, err
		}
		if base == nil || bytes.Contains(base.Body, cmdiMark) || bytes.Contains(base.Body, cmdiControl) {
			continue
		}
		if !reflectsValue(pt, base) || redirected(pt, base) {
			continue // the command's output has to reach the page; a redirecting point cannot show it
		}
		for _, pid := range cmdiPayloads {
			p := payload(pid)
			r, err := env.send(ctx, active.Probe(c.ID(), pt.URL, pt.Param, p))
			if err != nil {
				return out, err
			}
			if r == nil || !bytes.Contains(r.Body, cmdiMark) {
				continue
			}
			ctl, err := env.send(ctx, active.ControlProbe(c.ID(), pt.URL, pt.Param, p))
			if err != nil {
				return out, err
			}
			// the second multiplier must be evaluated as well, and must not echo the first:
			// the shell computes what we send, not a fixed or cached string
			if ctl == nil || !bytes.Contains(ctl.Body, cmdiControl) || bytes.Contains(ctl.Body, cmdiMark) {
				continue
			}
			out = append(out, evidence.New(c.ID(), "command_injection",
				map[string]string{"path": pt.URL.Path, "param": pt.Param},
				evidence.KindHttpResponse, pt.URL.Scheme+"://"+pt.URL.Host+pt.URL.Path+"?"+pt.Param,
				fmt.Sprintf("GET %s with %s=%s -> HTTP %d containing %s (the shell computed 7*191); %s -> %s (7*193). Only echo was run",
					pt.URL.Path, pt.Param, p.Value, r.Status, cmdiMark, p.Control, cmdiControl)))
			break
		}
	}
	return out, nil
}
