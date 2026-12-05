package activescan

import (
	"net/url"
	"testing"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
)

func pt(t *testing.T, raw, param string) Point {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return Point{URL: u, Param: param}
}

func TestPathShaped(t *testing.T) {
	for raw, want := range map[string]bool{
		"http://a.test/d?file=report.txt":    true,
		"http://a.test/d?page=include.php":   true,
		"http://a.test/d?p=docs/a":           true,
		"http://a.test/d?p=..%5Cwin.ini":     true,
		"http://a.test/d?id=42":              false,
		"http://a.test/d?q=shoes":            false,
		"http://a.test/d?q=":                 false,
		"http://a.test/d?v=1.0.12345678":     false,
		"http://a.test/d?name=hello%20world": false,
	} {
		p := pt(t, raw, "")
		p.Param = firstParam(p.URL)
		if got := pathShaped(p); got != want {
			t.Errorf("%s: pathShaped=%v want %v", raw, got, want)
		}
	}
}

func firstParam(u *url.URL) string {
	for k := range u.Query() {
		return k
	}
	return ""
}

func TestReflectsValueAndRedirected(t *testing.T) {
	p := pt(t, "http://a.test/greet?name=guest", "name")
	page := &active.Response{Body: []byte("<p>Hello guest</p>"), URL: p.URL}
	if !reflectsValue(p, page) || redirected(p, page) {
		t.Error("a page showing the value is a candidate")
	}
	if reflectsValue(p, &active.Response{Body: []byte("<p>Hello</p>"), URL: p.URL}) {
		t.Error("a page not showing the value is not")
	}
	if reflectsValue(pt(t, "http://a.test/greet?name=", "name"), page) {
		t.Error("an empty value proves nothing")
	}
	if !redirected(p, &active.Response{Location: "https://elsewhere.test/", URL: p.URL}) {
		t.Error("an unfollowed redirect")
	}
	other, _ := url.Parse("http://a.test/login")
	if !redirected(p, &active.Response{URL: other}) {
		t.Error("a followed redirect to another path")
	}
}
