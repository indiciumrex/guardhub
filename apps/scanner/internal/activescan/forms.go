package activescan

import (
	"bytes"
	"context"
	"fmt"
	"regexp"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

// ---- POST-form injection (POST lane, ADR-0008 §4 amendment) ----

// Forms puts the GET checks' inert XSS markers and read-only quotes into the
// username/email field of one login form and one password-reset form (the
// forms the auth check discovers), sent anonymously as a never-registered
// identity with the fixed wrong password. It needs no test account and never
// submits a real one: the login fails and the reset names no account, so no
// session, account or message results.
//
//   - reflected_xss_post: the answer's HTML parser builds the inert marker
//     element or attribute from the submitted username (the same marker and
//     parser as active_xss).
//   - sql_error_post: the username with one quote shows a database error that
//     neither the plain username nor the username with the quote doubled (a
//     valid SQL string) shows, and the doubled quote answers with the plain
//     username's status (the same rule as active_sqli's error technique).
//
// At most 2 XSS and 3 SQL submits per form (the client caps each technique at
// 3 per form action), one login and one reset form per scan. Registration
// forms are skipped: a submit there could create an account.
type Forms struct{}

// ID implements Check.
func (Forms) ID() string { return evidence.CheckActiveForms }

// signupHintRe: a form whose action, id/name/class or submit label names
// registration is never submitted (it could create an account).
var signupHintRe = regexp.MustCompile(`(?i)(sign[-_ ]?up|regist|join|create[-_ ]?account|new[-_ ]?account|enrol)`)

// Run implements Check.
func (c Forms) Run(ctx context.Context, env Env) ([]evidence.Finding, error) {
	var out []evidence.Finding
	done := map[formKind]bool{}
	for _, f := range (Auth{}).forms(env) {
		if done[f.kind] || signupHintRe.MatchString(f.hint) {
			continue
		}
		done[f.kind] = true
		fnd, err := c.xss(ctx, env, f)
		if err != nil {
			return out, err
		}
		out = append(out, fnd...)
		fnd, err = c.sqli(ctx, env, f)
		if err != nil {
			return out, err
		}
		out = append(out, fnd...)
	}
	return out, nil
}

// submit sends one catalogued marker in the form's username field, anonymously
// (no session: a failed login must not touch the consented account's session).
// nil, nil: the form cannot be submitted safely, or a cap/budget ended it.
func (c Forms) submit(ctx context.Context, env Env, f authForm, tech, pid string) (*active.Response, error) {
	r, err := active.FormInject(c.ID(), tech, f.action, f.hidden, f.userField, f.passField, payload(pid), payload("forms.pass.wrong"))
	if err != nil {
		return nil, nil
	}
	return send(ctx, env.Client, r)
}

func formLocation(f authForm) string {
	return f.action.Scheme + "://" + f.action.Host + f.action.Path + "?" + f.userField
}

func (c Forms) xss(ctx context.Context, env Env, f authForm) ([]evidence.Finding, error) {
	for _, pid := range []string{"forms.xss.tag", "forms.xss.attr"} {
		resp, err := c.submit(ctx, env, f, "forms.xss", pid)
		if err != nil || resp == nil {
			return nil, err
		}
		if !isHTML(resp) {
			return nil, nil
		}
		if ctxName := parsedMarker(resp.Body); ctxName != "" {
			return []evidence.Finding{evidence.New(c.ID(), "reflected_xss_post",
				map[string]string{"path": f.action.Path, "param": f.userField, "context": ctxName},
				evidence.KindHttpResponse, formLocation(f),
				fmt.Sprintf("POST %s with %s=<marker %s> -> HTTP %d; the HTML parser builds the marker (%s): '<', '>' and '\"' are not encoded",
					f.action.Path, f.userField, pid, resp.Status, ctxName))}, nil
		}
		// the attribute marker costs a submit only where the tag marker came back at all
		// (its prefix shows the value is written into the answer somewhere)
		if pid == "forms.xss.tag" && !bytes.Contains(resp.Body, []byte("gh7x")) {
			return nil, nil
		}
	}
	return nil, nil
}

func (c Forms) sqli(ctx context.Context, env Env, f authForm) ([]evidence.Finding, error) {
	base, err := c.submit(ctx, env, f, "forms.sqli", "forms.sqli.base")
	if err != nil || base == nil || sqlErrorRe.Match(base.Body) {
		return nil, err
	}
	q, err := c.submit(ctx, env, f, "forms.sqli", "forms.sqli.quote")
	if err != nil || q == nil {
		return nil, err
	}
	m := sqlErrorRe.Find(q.Body)
	if m == nil {
		return nil, nil
	}
	ctl, err := c.submit(ctx, env, f, "forms.sqli", "forms.sqli.ctl")
	if err != nil || ctl == nil {
		return nil, err
	}
	if sqlErrorRe.Match(ctl.Body) || ctl.Status != base.Status {
		return nil, nil
	}
	return []evidence.Finding{evidence.New(c.ID(), "sql_error_post",
		map[string]string{"path": f.action.Path, "param": f.userField},
		evidence.KindHttpResponse, formLocation(f),
		fmt.Sprintf("POST %s with a quote in %s -> HTTP %d with a database error (%q); the same value with the quote doubled -> HTTP %d without it, like the plain value",
			f.action.Path, f.userField, q.Status, evidence.Truncate(string(m), 80), ctl.Status))}, nil
}
