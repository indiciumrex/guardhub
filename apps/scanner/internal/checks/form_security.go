package checks

// form_security: where the forms of the home page and of the login page it
// links to would send what a visitor types (docs/checks/form_security.md). The
// pages are only read: no form is ever filled in or submitted.
//
//   - password_sent_unencrypted: a form with a password field submits to an
//     http:// address, from an http:// page or by an explicit http:// action.
//   - password_in_url: such a form uses GET, so the password becomes part of
//     the address (history, server logs, the Referer header).
//   - form_action_insecure: another form of an HTTPS page submits to http://.
//
// Only forms in the page's own HTML count. What the browser would stop or
// upgrade is not reported: upgrade-insecure-requests, a CSP form-action that
// refuses the address, and HSTS of the page's own host. A form without a method
// uses GET by default, but scripts usually take such forms over, so on a page
// with scripts only an explicit method="get" counts.

import (
	"bytes"
	"context"
	"net/url"
	"strings"

	htmlx "golang.org/x/net/html"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// FormSecurity implements the form_security check.
type FormSecurity struct{}

// ID implements Check.
func (FormSecurity) ID() string { return evidence.CheckFormSecurity }

// htmlForm is one form as the browser would submit it.
type htmlForm struct {
	action     *url.URL
	get        bool // an explicit method="get"
	noMethod   bool
	password   bool
	hasHandler bool // an onsubmit attribute
}

// Run implements Check.
func (c FormSecurity) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	f := newFetcher(t)
	root, err := f.get(ctx, "/")
	if err != nil {
		return nil, err
	}
	if root == nil {
		return nil, f.done()
	}
	pages := []*probe.Response{root}
	if login, ok := loginPage(root); ok {
		resp, err := f.getURL(ctx, login.String())
		if err != nil {
			return nil, err
		}
		if resp != nil {
			pages = append(pages, resp)
		}
	}
	var out []evidence.Finding
	seen := map[string]bool{} // one finding per key: the fix is the same
	for _, page := range pages {
		if page.StatusCode != 200 || page.RedirectRefused || !isHTMLDocument(page) {
			continue
		}
		forms, scripts := pageForms(page.URL, page.Body)
		for _, form := range forms {
			for _, key := range form.problems(page, scripts) {
				if seen[key] {
					continue
				}
				seen[key] = true
				method := "POST"
				if form.get || form.noMethod {
					method = "GET"
				}
				address := evidence.Truncate(form.action.Scheme+"://"+form.action.Host+form.action.EscapedPath(), 200)
				out = append(out, evidence.New(c.ID(), key, map[string]string{"action": address},
					evidence.KindHttpResponse, page.URL.Scheme+"://"+page.URL.Host+page.URL.EscapedPath(),
					"A form on this page submits by "+method+" to "+address))
			}
		}
	}
	return out, nil
}

// problems lists the finding keys one form deserves.
func (f htmlForm) problems(page *probe.Response, scripts bool) []string {
	var out []string
	insecure := f.action.Scheme == "http" && !trustworthyHost(f.action.Hostname()) && !browserProtects(page, f.action)
	switch {
	case insecure && f.password:
		out = append(out, "password_sent_unencrypted")
	case insecure && page.URL.Scheme == "https":
		out = append(out, "form_action_insecure")
	}
	if f.password && (f.get || (f.noMethod && !scripts && !f.hasHandler)) && formActionAllowed(page, f.action) {
		out = append(out, "password_in_url")
	}
	return out
}

// browserProtects reports whether the browser would refuse the plain-HTTP
// submission or upgrade it to HTTPS.
func browserProtects(page *probe.Response, action *url.URL) bool {
	header, meta := enforcedPolicies(page.Header, page.Body, true)
	for _, p := range append(header, meta...) {
		if _, ok := p["upgrade-insecure-requests"]; ok {
			return true
		}
	}
	if page.URL.Scheme == "https" && strings.EqualFold(action.Hostname(), page.URL.Hostname()) {
		if m := maxAgeRe.FindStringSubmatch(page.Header.Get("Strict-Transport-Security")); m != nil && strings.Trim(m[1], "0") != "" {
			return true
		}
	}
	return !formActionAllowed(page, action)
}

// formActionAllowed evaluates the pages' form-action directives for action
// (CSP3 §6.4.1; form-action does not fall back to default-src). A source it
// cannot judge counts as allowing nothing, so the form is not reported.
func formActionAllowed(page *probe.Response, action *url.URL) bool {
	header, meta := enforcedPolicies(page.Header, page.Body, true)
	for _, p := range append(header, meta...) {
		srcs, ok := p["form-action"]
		if !ok {
			continue
		}
		allowed := false
		for _, s := range srcs {
			switch s {
			case "*", action.Scheme + ":", strings.ToLower(action.Host), action.Scheme + "://" + strings.ToLower(action.Host):
				allowed = true
			case "'self'":
				allowed = allowed || (action.Scheme == page.URL.Scheme && strings.EqualFold(action.Host, page.URL.Host))
			}
		}
		if !allowed {
			return false
		}
	}
	return true
}

// pageForms returns the forms of the page's HTML and whether it has scripts.
// <template> contents are inert; <noscript> is text for a browser with scripts.
func pageForms(page *url.URL, body []byte) ([]htmlForm, bool) {
	doc, err := htmlx.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, false
	}
	base, baseSet, scripts := page, false, false
	var nodes []*htmlx.Node
	var walk func(n *htmlx.Node)
	walk = func(n *htmlx.Node) {
		if n.Type == htmlx.ElementNode {
			switch n.Data {
			case "template":
				return
			case "script":
				scripts = true
			case "base":
				if href := nodeAttr(n, "href"); href != "" && !baseSet {
					if u, err := page.Parse(href); err == nil {
						base, baseSet = u, true
					}
				}
			case "form":
				nodes = append(nodes, n)
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	var out []htmlForm
	for _, n := range nodes {
		form := htmlForm{action: page, hasHandler: nodeAttr(n, "onsubmit") != "", password: hasPasswordField(n)}
		if a := nodeAttr(n, "action"); a != "" {
			u, err := base.Parse(a)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				continue // javascript:, mailto: and the like
			}
			form.action = u
		}
		switch strings.ToLower(nodeAttr(n, "method")) {
		case "post", "dialog":
		case "get":
			form.get = true
		default:
			form.noMethod = true
		}
		out = append(out, form)
	}
	return out, scripts
}

func nodeAttr(n *htmlx.Node, key string) string {
	for _, a := range n.Attr {
		if a.Namespace == "" && a.Key == key {
			return strings.TrimSpace(a.Val)
		}
	}
	return ""
}

// hasPasswordField looks for a password field that would be submitted: one
// with a name, not disabled.
func hasPasswordField(n *htmlx.Node) bool {
	if n.Type == htmlx.ElementNode {
		if n.Data == "template" {
			return false
		}
		if n.Data == "input" && strings.EqualFold(nodeAttr(n, "type"), "password") && nodeAttr(n, "name") != "" {
			disabled := false
			for _, a := range n.Attr {
				disabled = disabled || a.Key == "disabled"
			}
			if !disabled {
				return true
			}
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if hasPasswordField(c) {
			return true
		}
	}
	return false
}
