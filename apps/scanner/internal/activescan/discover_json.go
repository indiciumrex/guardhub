package activescan

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
)

// jsonLinkRe is the whole of a JSON string value that names an endpoint: an absolute http(s)
// URL, or a root-relative path (optionally with a query). It uses the same character class as
// jsURLRe, so a route template ("/orders/{id}", "/orders/:id", "/orders/${id}") never matches:
// a URL is followed only when the API itself spelled it out, never filled in or guessed.
var jsonLinkRe = regexp.MustCompile(`^(?:https?://[^"'\s\\]{1,1000}|/[A-Za-z0-9_./~\-]{1,512}(?:\?[A-Za-z0-9_./~\-=&%+]{0,512})?)$`)

// jsonMaxLinks bounds the URLs taken from one JSON response.
const jsonMaxLinks = 32

// jsonMaxValues bounds the values walked in one JSON response (a huge list stops early).
const jsonMaxValues = 20000

// harvestJSON returns the same-origin URLs that a JSON document names as whole string values,
// in document order, deduplicated by path and parameter names. Protocol-relative values
// ("//host/x") are not root-relative paths and are dropped. It opens no connection; every
// safety decision (static asset, unsafe verb, scope) stays with the caller's enqueue path and
// active.Client.
func harvestJSON(origin, base *url.URL, body []byte) []*url.URL {
	dec := json.NewDecoder(bytes.NewReader(body))
	var out []*url.URL
	seen := map[string]bool{}
	// stack holds, per open container, whether it is an object; key is true when the next
	// string in the current object is a member name (names are never followed, only values).
	var stack []bool
	key := false
	for n := 0; n < jsonMaxValues && len(out) < jsonMaxLinks; n++ {
		tok, err := dec.Token()
		if err != nil {
			break // end of document or not JSON: what was read so far
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				stack = append(stack, true)
				key = true
			case '[':
				stack = append(stack, false)
				key = false
			default: // '}' or ']': back in the parent, after one of its values
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				key = len(stack) > 0 && stack[len(stack)-1]
			}
			continue
		}
		inObject := len(stack) > 0 && stack[len(stack)-1]
		isName := inObject && key
		if inObject {
			key = !key // a member name is followed by its value, a value by the next name
		}
		s, ok := tok.(string)
		if isName || !ok || len(s) < 2 || s[:2] == "//" || !jsonLinkRe.MatchString(s) {
			continue
		}
		u, err := base.Parse(s)
		if err != nil {
			continue
		}
		u.Fragment = ""
		if !sameOrigin(origin, u) || u.Path == "" {
			continue
		}
		k := u.Path + "?" + sortedKeys(u.Query())
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, u)
	}
	return out
}
