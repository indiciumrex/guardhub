package activescan

import (
	"context"
	"fmt"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

// ---- CRLF / HTTP response header injection ----

// CRLF: a parameter written into a response header (a redirect's Location, a
// cookie, a download's file name...) without removing line breaks, so the
// value can start a header of its own. Each payload is a word, one line break
// (CR LF, or a bare LF for servers that strip only CR) and GuardHub's one inert
// header, X-Guardhub-Crlf: gh7c1. The finding needs that header in the answer
// to the payload, and not in the answer to the control: the same text with a
// space for the break, so a server that echoes the text into one header (or
// always sends such a header) cannot match. Requests are never redirected
// (active.NoFollow): the first answer's own headers are the evidence. One
// break, never an empty line: no second response and no body are injected,
// and nothing a browser or cache acts on.
type CRLF struct{}

// ID implements Check.
func (CRLF) ID() string { return evidence.CheckActiveCrlf }

var crlfPayloads = []string{"crlf.crlf", "crlf.lf"}

// Run implements Check.
func (c CRLF) Run(ctx context.Context, env Env) ([]evidence.Finding, error) {
	var out []evidence.Finding
	for _, pt := range env.Points {
		for _, pid := range crlfPayloads {
			p := payload(pid)
			r, err := env.send(ctx, active.NoFollow(active.Probe(c.ID(), pt.URL, pt.Param, p)))
			if err != nil {
				return out, err
			}
			if r == nil || !injectedHeader(r) {
				continue
			}
			ctl, err := env.send(ctx, active.NoFollow(active.ControlProbe(c.ID(), pt.URL, pt.Param, p)))
			if err != nil {
				return out, err
			}
			if ctl == nil || injectedHeader(ctl) {
				continue
			}
			brk := "CR LF"
			if pid == "crlf.lf" {
				brk = "a bare LF"
			}
			out = append(out, evidence.New(c.ID(), "header_injection",
				map[string]string{"path": pt.URL.Path, "param": pt.Param},
				evidence.KindHttpResponse, pt.URL.Scheme+"://"+pt.URL.Host+pt.URL.Path+"?"+pt.Param,
				fmt.Sprintf("GET %s with %s=gh7q<%s>%s: %s -> HTTP %d with a response header %s: %s of its own; the same text with a space for the break -> HTTP %d without it. Redirects not followed; one inert header, no empty line",
					pt.URL.Path, pt.Param, brk, active.CRLFHeader, active.CRLFMark, r.Status,
					active.CRLFHeader, active.CRLFMark, ctl.Status)))
			break
		}
	}
	return out, nil
}

// injectedHeader: the answer carries GuardHub's header as a header of its own.
// Its value is the mark, alone or followed by the rest of the line the
// application was writing (`Set-Cookie: lang=<v>; Path=/` gives
// `gh7c1; Path=/`), never the mark run into more letters or digits.
func injectedHeader(r *active.Response) bool {
	for _, v := range r.Header.Values(active.CRLFHeader) {
		rest, ok := strings.CutPrefix(strings.TrimSpace(v), active.CRLFMark)
		if ok && (rest == "" || !isWordByte(rest[0])) {
			return true
		}
	}
	return false
}

func isWordByte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_'
}
