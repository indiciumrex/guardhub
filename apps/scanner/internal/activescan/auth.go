package activescan

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	htmlx "golang.org/x/net/html"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
)

// ---- auth & session (POST lane, ADR-0008 §4 amendment) ----

// Auth looks for three authentication weaknesses that need a POST, so it runs
// only on the narrow, consented POST lane: it needs one consented test account
// (Env.CredsA) and is silent without it.
//
//   - session_fixation: a session id issued before login is still valid and
//     authenticated after the account logs in with it (the server never
//     rotates the session on authentication).
//   - username_enumeration: a login form answers a real username differently
//     from two never-registered usernames that answer alike (so the difference
//     is the form telling attackers which accounts exist, not per-request
//     noise).
//   - reset_enumeration: the same, on a password-reset request form.
//
// Every submission goes through the POST lane's fixed catalogue values and the
// per-form caps (post.go): at most 3 submits and 1 real-account submit per
// form per technique. The real account's password is sent only once, for the
// fixation login; enumeration never logs in (fixed wrong password), so no new
// session is created. A reset submit sends exactly one real reset request to
// the consented test account.
type Auth struct{}

// ID implements Check.
func (Auth) ID() string { return evidence.CheckActiveAuth }

var (
	userFieldRe  = regexp.MustCompile(`(?i)(^|[_\-])(user(name)?|email|e-?mail|login|account|userid|uid|loginid)([_\-]|$)`)
	resetHintRe  = regexp.MustCompile(`(?i)(reset|forgot|recover|lost[-_]?pass)`)
	sessCookieRe = regexp.MustCompile(`(?i)(session|sess|sid|phpsessid|jsessionid|asp\.net_sessionid|auth|token|login|connect\.sid|_sess)`)
)

// Run implements Check.
func (c Auth) Run(ctx context.Context, env Env) ([]evidence.Finding, error) {
	if !env.CredsA.Set() { // no consented test account: the POST lane does not open
		return nil, nil
	}
	forms := c.forms(env)
	var out []evidence.Finding
	// One login form and one reset form per scan: the consented account gets at most one
	// real login, one wrong-password attempt and one reset request (the client enforces it too).
	done := map[formKind]bool{}
	for _, f := range forms {
		if done[f.kind] {
			continue
		}
		done[f.kind] = true
		if f.kind == formLogin {
			fnd, err := c.fixation(ctx, env, f)
			if err != nil {
				return out, err
			}
			out = append(out, fnd...)
			fnd, err = c.enumerate(ctx, env, f, "username_enumeration")
			if err != nil {
				return out, err
			}
			out = append(out, fnd...)
		} else {
			fnd, err := c.enumerate(ctx, env, f, "reset_enumeration")
			if err != nil {
				return out, err
			}
			out = append(out, fnd...)
		}
	}
	return out, nil
}

type formKind int

const (
	formLogin formKind = iota
	formReset
)

type authForm struct {
	kind      formKind
	page      *url.URL   // the page the form was found on
	action    *url.URL   // where it submits
	userField string     // the username/email field name
	passField string     // the password field name ("" for a reset form)
	hidden    url.Values // the form's other fields (hidden tokens, defaults)
	hint      string     // the action, the form's id/name/class and submit labels (sign-up filter)
}

// signupHintRe: a form whose action, id/name/class or submit label names
// registration is never submitted by either POST-lane check (a fake username
// with a fixed password could create an account; ADR-0008 §4: no body that
// stores or changes data).
var signupHintRe = regexp.MustCompile(`(?i)(sign[-_ ]?up|regist|join|create[-_ ]?account|new[-_ ]?account|enrol)`)

// forms finds POST login and reset forms on the crawled pages (+ start pages),
// deduplicated by action and field set.
func (c Auth) forms(env Env) []authForm {
	seen := map[string]bool{}
	var out []authForm
	for _, p := range env.Pages {
		if p.Resp == nil || !isHTML(p.Resp) {
			continue
		}
		for _, f := range parseAuthForms(p.URL, p.Resp.Body) {
			if !sameOrigin(env.Origin, f.action) {
				continue // the POST lane stays on the exact origin
			}
			if signupHintRe.MatchString(f.hint) {
				continue // a registration form could create an account: never submitted
			}
			key := string(rune(f.kind)) + "|" + f.action.String() + "|" + f.userField + "|" + f.passField
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, f)
		}
	}
	return out
}

// parseAuthForms extracts POST login and reset forms from an HTML body.
func parseAuthForms(page *url.URL, body []byte) []authForm {
	var out []authForm
	z := htmlx.NewTokenizer(bytes.NewReader(body))
	type field struct{ name, typ, val string }
	var (
		inForm  bool
		method  string
		action  *url.URL
		formID  string
		submits []string
		fields  []field
	)
	flush := func() {
		if !inForm || action == nil || !strings.EqualFold(method, "post") {
			return
		}
		var userField, passField string
		for _, f := range fields {
			t := strings.ToLower(f.typ)
			if t == "password" {
				if passField == "" {
					passField = f.name
				}
				continue
			}
			if userField == "" && f.name != "" && (t == "" || t == "text" || t == "email" || t == "tel") && userFieldRe.MatchString(f.name) {
				userField = f.name
			}
		}
		hidden := url.Values{}
		for _, f := range fields {
			if f.name == "" || f.name == userField || f.name == passField {
				continue
			}
			t := strings.ToLower(f.typ)
			if t == "submit" || t == "button" || t == "file" {
				continue
			}
			hidden.Set(f.name, f.val)
		}
		hint := action.String() + " " + formID + " " + strings.Join(submits, " ")
		switch {
		case userField != "" && passField != "":
			out = append(out, authForm{kind: formLogin, page: page, action: action, userField: userField, passField: passField, hidden: hidden, hint: hint})
		case userField != "" && passField == "":
			// a reset-request form: no password field, and a reset hint in the action, the form id
			// or a submit label (so a generic newsletter/search form is not mistaken for one)
			isReset := resetHintRe.MatchString(action.String()) || resetHintRe.MatchString(formID) || resetHintRe.MatchString(page.String())
			for _, s := range submits {
				if resetHintRe.MatchString(s) {
					isReset = true
				}
			}
			if isReset {
				out = append(out, authForm{kind: formReset, page: page, action: action, userField: userField, passField: "", hidden: hidden, hint: hint})
			}
		}
	}
	reset := func() { inForm, method, action, formID, submits, fields = false, "", nil, "", nil, nil }
	for {
		tt := z.Next()
		if tt == htmlx.ErrorToken {
			break
		}
		tok := z.Token()
		attr := func(k string) string {
			for _, a := range tok.Attr {
				if a.Key == k {
					return strings.TrimSpace(a.Val)
				}
			}
			return ""
		}
		switch {
		case tt == htmlx.EndTagToken && tok.Data == "form":
			flush()
			reset()
		case (tt == htmlx.StartTagToken || tt == htmlx.SelfClosingTagToken) && tok.Data == "form":
			flush()
			reset()
			inForm = true
			method = attr("method")
			formID = attr("id") + " " + attr("name") + " " + attr("class")
			if u, err := page.Parse(attr("action")); err == nil {
				u.Fragment = ""
				action = u
			} else {
				action = page
			}
		case (tt == htmlx.StartTagToken || tt == htmlx.SelfClosingTagToken) && inForm && (tok.Data == "input" || tok.Data == "select" || tok.Data == "textarea" || tok.Data == "button"):
			name := attr("name")
			typ := attr("type")
			if tok.Data == "select" || tok.Data == "textarea" {
				typ = "text"
			}
			if strings.EqualFold(typ, "submit") || tok.Data == "button" {
				submits = append(submits, name+" "+attr("value"))
			}
			fields = append(fields, field{name: name, typ: typ, val: attr("value")})
		}
	}
	flush() // a form left unclosed at EOF
	return out
}

// fixation: a pre-login session id still authenticated after login, with no
// rotation on login.
func (c Auth) fixation(ctx context.Context, env Env, f authForm) ([]evidence.Finding, error) {
	if env.SessionA == nil || len(env.SessionA.Marker) < 6 {
		return nil, nil // need account A's marker to confirm an authenticated page
	}
	// 1. an anonymous GET of the login page to obtain a pre-login session cookie
	pre, err := env.Client.Send(ctx, active.Baseline(c.ID(), f.page))
	if err != nil {
		return nil, err
	}
	if pre == nil {
		return nil, nil
	}
	preName, preVal := sessionCookie(pre.Header)
	if preName == "" {
		return nil, nil // no pre-login session to fix
	}
	fixed := &active.Session{Name: "fixation", Cookie: preName + "=" + preVal, Marker: env.SessionA.Marker}
	// 2. log in with the real account while carrying the pre-login cookie
	login, err := active.FixationLogin(c.ID(), f.action, f.hidden, f.userField, f.passField, env.CredsA, fixed)
	if err != nil {
		return nil, nil // a form we cannot submit safely is not acted on
	}
	resp, err := env.Client.Send(ctx, login)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, nil
	}
	// did the server rotate the session on login? (a new session value => not vulnerable)
	if n, v := sessionCookie(resp.Header); n != "" && (n != preName || v != preVal) {
		return nil, nil
	}
	// 3. is the pre-login cookie authenticated now? ask for the landing page carrying it
	landing := f.page
	if loc := strings.TrimSpace(resp.Location); loc != "" {
		if u, perr := f.action.Parse(loc); perr == nil && sameOrigin(env.Origin, u) {
			landing = u
		}
	}
	after, err := env.Client.Send(ctx, active.AsSession(active.Baseline(c.ID(), landing), fixed))
	if err != nil {
		return nil, err
	}
	if after == nil || after.Status != http.StatusOK || !bytes.Contains(after.Body, []byte(env.SessionA.Marker)) {
		return nil, nil
	}
	return []evidence.Finding{evidence.New(c.ID(), "session_fixation",
		map[string]string{"path": f.action.Path, "form": f.userField + "/" + f.passField},
		evidence.KindHttpResponse, f.action.Scheme+"://"+f.action.Host+f.action.Path,
		fmt.Sprintf("a %s cookie set before login was still valid and authenticated after the test account logged in, and login did not rotate it: the session id can be fixed", preName))}, nil
}

// enumerate: the login or reset form answers the real username unlike two
// never-registered usernames that answer alike.
func (c Auth) enumerate(ctx context.Context, env Env, f authForm, key string) ([]evidence.Finding, error) {
	real, p1, p2, err := c.threeSubmits(ctx, env, f)
	if err != nil {
		return nil, err
	}
	if real == nil || p1 == nil || p2 == nil {
		return nil, nil
	}
	sReal, s1, s2 := submitSig(real, env), submitSig(p1, env), submitSig(p2, env)
	// the two never-registered usernames must agree (the stability control: a page that varies
	// per request — a nonce, a timestamp — fails this and is never reported), and the real one
	// must differ from them.
	if s1 != s2 || sReal == s1 {
		return nil, nil
	}
	loc := "login form"
	if key == "reset_enumeration" {
		loc = "password-reset form"
	}
	return []evidence.Finding{evidence.New(c.ID(), key,
		map[string]string{"path": f.action.Path, "form": f.userField},
		evidence.KindHttpResponse, f.action.Scheme+"://"+f.action.Host+f.action.Path,
		fmt.Sprintf("the %s answers a real account's username differently from two never-registered usernames that answer identically: the form reveals which usernames exist", loc))}, nil
}

func (c Auth) threeSubmits(ctx context.Context, env Env, f authForm) (real, p1, p2 *active.Response, err error) {
	absent1, _ := active.PayloadByID("auth.user.absent1")
	absent2, _ := active.PayloadByID("auth.user.absent2")
	wrong, _ := active.PayloadByID("auth.pass.wrong")
	var rReal, r1, r2 active.Request
	if f.kind == formLogin {
		if rReal, err = active.EnumReal(c.ID(), f.action, f.hidden, f.userField, f.passField, env.CredsA, wrong); err != nil {
			return nil, nil, nil, nil
		}
		if r1, err = active.EnumProbe(c.ID(), f.action, f.hidden, f.userField, f.passField, absent1, wrong); err != nil {
			return nil, nil, nil, nil
		}
		if r2, err = active.EnumProbe(c.ID(), f.action, f.hidden, f.userField, f.passField, absent2, wrong); err != nil {
			return nil, nil, nil, nil
		}
	} else {
		if rReal, err = active.ResetReal(c.ID(), f.action, f.hidden, f.userField, env.CredsA); err != nil {
			return nil, nil, nil, nil
		}
		if r1, err = active.ResetProbe(c.ID(), f.action, f.hidden, f.userField, absent1); err != nil {
			return nil, nil, nil, nil
		}
		if r2, err = active.ResetProbe(c.ID(), f.action, f.hidden, f.userField, absent2); err != nil {
			return nil, nil, nil, nil
		}
	}
	if real, err = env.Client.Send(ctx, rReal); err != nil {
		return nil, nil, nil, err
	}
	if p1, err = env.Client.Send(ctx, r1); err != nil {
		return nil, nil, nil, err
	}
	if p2, err = env.Client.Send(ctx, r2); err != nil {
		return nil, nil, nil, err
	}
	return real, p1, p2, nil
}

// submitSig is the part of a response that a username-enumeration difference
// shows in: the HTTP status, the Location path, and the visible body with
// per-request noise and the submitted identifiers removed. Set-Cookie is left
// out on purpose: a framework that sets a flash/session cookie on only one
// error branch would otherwise read as enumeration — a false positive.
func submitSig(r *active.Response, env Env) string {
	loc := ""
	if u, err := url.Parse(strings.TrimSpace(r.Location)); err == nil {
		loc = u.Path
	}
	body := normalizeAuthBody(r.Body, env.CredsA.Username)
	return fmt.Sprintf("%d|%s|%s", r.Status, loc, body)
}

var (
	tagRe       = regexp.MustCompile(`(?s)<[^>]*>`)
	hexBlobRe   = regexp.MustCompile(`[A-Fa-f0-9]{8,}`)
	tokenBlobRe = regexp.MustCompile(`[A-Za-z0-9_\-]{20,}`)
	digitsRe    = regexp.MustCompile(`\d+`)
	spaceRe     = regexp.MustCompile(`\s+`)
)

// normalizeAuthBody reduces a body to its stable visible text: tags removed,
// the submitted usernames and wrong password removed, CSRF tokens / nonces /
// numbers removed, whitespace collapsed. Two responses that differ only in
// per-request noise normalize to the same string.
func normalizeAuthBody(body []byte, realUser string) string {
	s := string(body)
	s = tagRe.ReplaceAllString(s, " ")
	for _, v := range []string{realUser, "gh7-absent-a1@user.gh-canary.invalid", "gh7-absent-b2@user.gh-canary.invalid", "gh7-not-a-valid-password-Zx9q"} {
		if v != "" {
			s = strings.ReplaceAll(s, v, " ")
		}
	}
	s = strings.ToLower(s)
	s = hexBlobRe.ReplaceAllString(s, " ")
	s = tokenBlobRe.ReplaceAllString(s, " ")
	s = digitsRe.ReplaceAllString(s, " ")
	s = spaceRe.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

// sessionCookie returns the name and value of the first session-like cookie in
// the response's Set-Cookie headers ("" if none).
func sessionCookie(h http.Header) (string, string) {
	for _, sc := range h.Values("Set-Cookie") {
		part := sc
		if i := strings.IndexByte(part, ';'); i >= 0 {
			part = part[:i]
		}
		i := strings.IndexByte(part, '=')
		if i <= 0 {
			continue
		}
		name := strings.TrimSpace(part[:i])
		val := strings.TrimSpace(part[i+1:])
		if val != "" && sessCookieRe.MatchString(name) {
			return name, val
		}
	}
	return "", ""
}
