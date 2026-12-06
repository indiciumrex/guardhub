package activescan

// Cost filters: they decide which points a check spends requests on. They never
// make a finding more likely, only skip points where the check's signal cannot
// appear, so the shared request budget reaches every check.

import (
	"bytes"
	"regexp"

	"github.com/hksolutions/guardhub/apps/scanner/internal/active"
)

// reflectsValue reports whether the point's current value appears in its
// baseline page. Checks whose evidence is output in the page (cmdi, SSTI) only
// probe such points.
func reflectsValue(pt Point, base *active.Response) bool {
	v := pt.URL.Query().Get(pt.Param)
	return v != "" && bytes.Contains(base.Body, []byte(v))
}

// numericRe: a value made of digits only.
var numericRe = regexp.MustCompile(`^[0-9]{1,18}$`)

// numericValue reports whether the point's current value is a number (a
// double-quoted SQL string is not tried there).
func numericValue(pt Point) bool {
	return numericRe.MatchString(pt.URL.Query().Get(pt.Param))
}

// redirected reports whether the baseline answer was a redirect (followed or not).
func redirected(pt Point, base *active.Response) bool {
	return base.Location != "" || (base.URL != nil && base.URL.Path != pt.URL.Path)
}

// pathShapedRe: a value with a directory separator or a file extension.
var pathShapedRe = regexp.MustCompile(`(?i)[/\\]|\.[a-z0-9]{1,5}$`)

// pathShaped reports whether the point's value names a file or a path.
func pathShaped(pt Point) bool {
	return pathShapedRe.MatchString(pt.URL.Query().Get(pt.Param))
}
