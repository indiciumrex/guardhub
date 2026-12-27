package checks

// http_hardening, deeper reads (docs/checks/http_hardening.md):
//   - CORS origin validation: when the home page does not trust every origin,
//     it is asked with the Origin headers a lax allow-list check lets through:
//     a look-alike that only starts or only ends with the site's name, any
//     subdomain of the site, and the site's own name over http://. Each is one
//     GET with an Origin header, exactly what a browser sends; no cookies.
//   - X-Frame-Options as the HTML standard processes it (repeated headers,
//     conflicting values).
//   - <meta name="referrer"> as the HTML standard applies it: it replaces the
//     header's policy for the page.

import (
	"bytes"
	"strings"

	htmlx "golang.org/x/net/html"

	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// corsLabel names the probe origins below. It is never a real site: the
// look-alikes are only an Origin header, never resolved or contacted.
const corsLabel = "guardhub-cors-check"

// corsVariant is one lax-allow-list probe: the Origin sent and the key a
// credentialed echo of it produces.
type corsVariant struct {
	origin, key string
}

// corsLookalikes: origins an attacker could own that a prefix or suffix match
// on the site's name accepts. hostPort keeps a non-default port, as browsers
// put it in Origin; the "starts with" look-alike carries the bare host name,
// because a real origin cannot have a port in the middle of its host.
func corsLookalikes(scheme, host, hostPort string) []corsVariant {
	return []corsVariant{
		// "starts with https://example.com": https://example.com.guardhub-cors-check.invalid
		{scheme + "://" + host + "." + corsLabel + ".invalid", "cors_lookalike_origin_with_credentials"},
		// "ends with example.com": https://guardhub-cors-checkexample.com
		{scheme + "://" + corsLabel + hostPort, "cors_lookalike_origin_with_credentials"},
	}
}

// corsSubdomain: any subdomain of the site (a takeover or XSS there reads the
// site's logged-in responses).
func corsSubdomain(scheme, hostPort string) corsVariant {
	return corsVariant{scheme + "://" + corsLabel + "." + hostPort, "cors_subdomain_with_credentials"}
}

// corsHTTPOrigin: the site's own name over plain http, asked only of an https
// site (a network attacker who controls the http page reads the https one).
func corsHTTPOrigin(hostPort string) corsVariant {
	return corsVariant{"http://" + hostPort, "cors_http_origin_with_credentials"}
}

// xfoFrameable: X-Frame-Options is present and, as the HTML standard's
// "check a navigation response's adherence to X-Frame-Options" reads it,
// lets any site frame the page (frame-ancestors is checked by the caller).
// Values are split on commas, trimmed, lowercased and deduplicated:
//   - one value: only deny and sameorigin protect (allow-from and allowall do not);
//   - several values: deny, sameorigin or allowall among them blocks framing;
//     otherwise (e.g. two allow-from) the page is frameable.
func xfoFrameable(values []string) bool {
	set := map[string]bool{}
	for _, v := range values {
		for _, tok := range strings.Split(v, ",") {
			if tok = strings.ToLower(strings.TrimSpace(tok)); tok != "" {
				set[tok] = true
			}
		}
	}
	if len(set) == 0 {
		return false // an empty header is no header: security_headers' business
	}
	if len(set) > 1 {
		return !set["deny"] && !set["sameorigin"] && !set["allowall"]
	}
	return !set["deny"] && !set["sameorigin"]
}

// referrerTokens are the policy tokens browsers know (Referrer Policy §3).
var referrerTokens = map[string]bool{"no-referrer": true, "no-referrer-when-downgrade": true, "origin": true,
	"origin-when-cross-origin": true, "same-origin": true, "strict-origin": true,
	"strict-origin-when-cross-origin": true, "unsafe-url": true}

// metaReferrerLegacy: the HTML standard's legacy <meta name="referrer"> values.
var metaReferrerLegacy = map[string]string{"never": "no-referrer", "default": "strict-origin-when-cross-origin",
	"always": "unsafe-url", "origin-when-crossorigin": "origin-when-cross-origin"}

// headerReferrerPolicy: the LAST token browsers recognise across all
// Referrer-Policy headers ("" = none).
func headerReferrerPolicy(values []string) string {
	last := ""
	for _, v := range values {
		for _, tok := range strings.Split(v, ",") {
			if tok = strings.ToLower(strings.TrimSpace(tok)); referrerTokens[tok] {
				last = tok
			}
		}
	}
	return last
}

// metaReferrerPolicy: the policy the page's <meta name="referrer"> elements
// leave in force, in document order, each valid one replacing the policy
// ("" = no valid meta). Read from the first 64 KiB, as the CSP <meta> tags.
func metaReferrerPolicy(body []byte) string {
	if len(body) > 64<<10 {
		body = body[:64<<10]
	}
	policy := ""
	z := htmlx.NewTokenizer(bytes.NewReader(body))
	for {
		tt := z.Next()
		if tt == htmlx.ErrorToken {
			return policy
		}
		if tt != htmlx.StartTagToken && tt != htmlx.SelfClosingTagToken {
			continue
		}
		name, hasAttr := z.TagName()
		if string(name) != "meta" || !hasAttr {
			continue
		}
		var metaName, content string
		var hasContent bool
		for {
			k, v, more := z.TagAttr()
			switch string(k) {
			case "name":
				metaName = strings.ToLower(strings.TrimSpace(string(v)))
			case "content":
				content, hasContent = strings.ToLower(strings.TrimSpace(string(v))), true
			}
			if !more {
				break
			}
		}
		if metaName != "referrer" || !hasContent {
			continue
		}
		if l, ok := metaReferrerLegacy[content]; ok {
			content = l
		}
		if referrerTokens[content] {
			policy = content
		}
	}
}

// effectiveReferrerPolicy: a valid <meta name="referrer"> replaces the
// header's policy for the document.
func effectiveReferrerPolicy(resp *probe.Response, document bool) (policy string, fromMeta bool) {
	policy = headerReferrerPolicy(resp.Header.Values("Referrer-Policy"))
	if document {
		if m := metaReferrerPolicy(resp.Body); m != "" {
			return m, true
		}
	}
	return policy, false
}
