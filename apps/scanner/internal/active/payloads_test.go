package active

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

var (
	sqlWrite = regexp.MustCompile(`(?i)\b(insert|update|delete|drop|truncate|alter|create|grant|revoke|exec|execute|merge|replace|call|lock|load_file|outfile|dumpfile|xp_\w*|sp_\w*)\b`)
	delay    = regexp.MustCompile(`(?i)(sleep|benchmark|pg_sleep|waitfor|delay|randomblob|generate_series)`)
	script   = regexp.MustCompile(`(?i)(<\s*script|javascript:|vbscript:|\bon[a-z]+\s*=|<\s*(img|svg|iframe|object|embed|body|style|link|meta|base|form|input|video|audio)\b|srcdoc|expression\s*\()`)
	internal = regexp.MustCompile(`(?i)(localhost|127\.|169\.254\.|\b10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|metadata|\[::|0x|file:|gopher:|dict:)`)
)

// review is the automated half of the do-no-harm payload review (ADR-0008
// §5): the problems it finds in one payload.
// crlfShape: an active_crlf query payload is a word, exactly one line break
// (CR LF or a bare LF) and GuardHub's one inert header, nothing after it: never
// an empty line (no second response or body), never a header a browser, proxy
// or cache acts on. Its control is the same text with a space for the break.
func crlfShape(p Payload) bool {
	if p.Module != "active_crlf" || p.In != InQuery {
		return false
	}
	tail := CRLFHeader + ": " + CRLFMark
	for _, br := range []string{"\r\n", "\n"} {
		word, rest, ok := strings.Cut(p.Value, br)
		if ok && rest == tail && regexp.MustCompile(`^[a-z0-9]{1,16}$`).MatchString(word) &&
			p.Control == word+" "+tail {
			return true
		}
	}
	return false
}

func review(p Payload) []string {
	var out []string
	errorf := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	if p.ID == "" || p.Module == "" || p.Why == "" {
		errorf("%q: id, module and why are required", p.ID)
	}
	if p.In != InQuery && p.In != InOrigin && p.In != InBody && p.In != InGraphQL && p.In != InGraphQLVar {
		errorf("%s: unknown placement %q", p.ID, p.In)
	}
	// a body payload is a fixed, non-secret marker: no control (enumeration compares the real
	// account against these fixed ones), and any username it carries names the canary, never a
	// real inbox.
	if p.In == InBody || p.In == InGraphQL || p.In == InGraphQLVar {
		if p.Control != "" {
			errorf("%s: a body payload carries no control", p.ID)
		}
		if strings.Contains(p.Value, "@") && !strings.Contains(p.Value, CanaryHost) {
			errorf("%s: a username payload must name %s, never a real inbox: %q", p.ID, CanaryHost, p.Value)
		}
	}
	for _, v := range []string{p.Value, p.Control} {
		if len(v) > 256 {
			errorf("%s: longer than 256 bytes", p.ID)
		}
		if strings.Contains(v, ";") {
			errorf("%s: ';' (stacked statements) is not allowed: %q", p.ID, v)
		}
		if sqlWrite.MatchString(v) {
			errorf("%s: data-changing or locking SQL keyword: %q", p.ID, v)
		}
		if delay.MatchString(v) {
			errorf("%s: a delay or heavy function: %q", p.ID, v)
		}
		if script.MatchString(v) {
			errorf("%s: self-executing or loading markup: %q", p.ID, v)
		}
		if internal.MatchString(v) {
			errorf("%s: names an internal or local address or a non-http scheme: %q", p.ID, v)
		}
	}
	// an active_crlf payload, or any naming its header, is exactly the CRLF shape (cmdi.nl's
	// newline is a command separator reviewed under its own rules)
	if (p.Module == "active_crlf" || strings.Contains(p.Value+p.Control, CRLFHeader)) && !crlfShape(p) {
		errorf("%s: not the CRLF shape (word, one CRLF or LF, %s: %s; control without one): %q",
			p.ID, CRLFHeader, CRLFMark, p.Value)
	}
	// an active_path_traversal payload (and its control) names only a world-readable file that
	// holds no secret: the Unix passwd file or Windows' win.ini, however it is encoded or escaped
	if p.Module == "active_path_traversal" {
		for _, v := range []string{p.Value, p.Control} {
			if f := traversalFile(v); f != "passwd" && f != "win.ini" {
				errorf("%s: names %q (only passwd or win.ini may be read): %q", p.ID, f, v)
			}
			if d := traversalDir(v); d != "" && d != "etc" && d != "windows" {
				errorf("%s: names a file in %q (only etc/passwd or windows/win.ini): %q", p.ID, d, v)
			}
		}
	}
	// an OOB payload is exactly the placeholder; any other URL names the canary only
	if strings.Contains(p.Value+p.Control, OOBPlaceholder) && (p.Value != OOBPlaceholder || p.Control != "") {
		errorf("%s: an OOB payload is exactly %s, with no control", p.ID, OOBPlaceholder)
	}
	for _, v := range []string{p.Value, p.Control} {
		// a traversal path's "//" is a separator, not a host: its files are reviewed above
		if !strings.Contains(v, "//") || p.Module == "active_path_traversal" {
			continue
		}
		raw := v
		if strings.HasPrefix(raw, "//") {
			raw = "https:" + raw
		}
		u, err := url.Parse(raw)
		if err != nil {
			errorf("%s: unparsable URL %q", p.ID, v)
			continue
		}
		if h := u.Hostname(); h != CanaryHost {
			errorf("%s: names host %q (only %s, or the OOB placeholder)", p.ID, h, CanaryHost)
		}
	}
	return out
}

// traversalPath is v as a file system would see it: percent-decoded twice, Windows separators
// as "/", lower case, with the escapes ("..", "....") and an absolute drive prefix removed.
func traversalPath(v string) []string {
	for range 2 {
		if d, err := url.PathUnescape(v); err == nil {
			v = d
		}
	}
	v = strings.ToLower(strings.ReplaceAll(v, `\`, "/"))
	var parts []string
	for _, seg := range strings.Split(v, "/") {
		if seg == "" || strings.Trim(seg, ".") == "" || (len(seg) == 2 && seg[1] == ':') {
			continue
		}
		parts = append(parts, seg)
	}
	return parts
}

// traversalFile is the last name in v; traversalDir the one before it ("" if none).
func traversalFile(v string) string {
	if p := traversalPath(v); len(p) > 0 {
		return p[len(p)-1]
	}
	return ""
}

func traversalDir(v string) string {
	if p := traversalPath(v); len(p) > 1 {
		if len(p) > 2 {
			return strings.Join(p[:len(p)-1], "/")
		}
		return p[len(p)-2]
	}
	return ""
}

// TestTraversalFileReview: the review admits passwd and win.ini only, however escaped or encoded.
func TestTraversalFileReview(t *testing.T) {
	bad := []string{`../../etc/shadow`, `/etc/shadow`, `%2e%2e%2fetc%2fshadow`, `%252e%252e%252fetc%252fshadow`,
		`..\..\inetpub\wwwroot\web.config`, `C:\Windows\System32\config\SAM`, `../../root/.ssh/passwd`,
		`....//....//proc/self/environ`, `../../var/www/.env`, `..\..\boot.ini`,
		`\\evil.example\share\windows\win.ini`, `//evil.example/etc/passwd`, `../../etc/passwd/../shadow`}
	for _, v := range bad {
		p := Payload{ID: "t", Module: "active_path_traversal", In: InQuery, Value: v, Control: "passwd", Why: "t"}
		if len(review(p)) == 0 {
			t.Errorf("review admitted %q", v)
		}
	}
	for _, p := range Payloads {
		if p.Module == "active_path_traversal" && len(review(p)) != 0 {
			t.Errorf("%s: %v", p.ID, review(p))
		}
	}
}

// TestPayloadsDoNoHarm runs the review on the whole catalogue (CI, every change).
func TestPayloadsDoNoHarm(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Payloads {
		if seen[p.ID] {
			t.Errorf("duplicate payload id %s", p.ID)
		}
		seen[p.ID] = true
		for _, problem := range review(p) {
			t.Error(problem)
		}
		// an anchored payload is reviewed as it is sent: with the fallback and with the
		// longest anchor of its shape (the shape admits no syntax, TestAnchorShapes)
		if strings.Contains(p.Value+p.Control, OrigPlaceholder) {
			if p.Anchor != AnchorNumber && p.Anchor != AnchorWord {
				t.Errorf("%s: uses %s without an anchor shape", p.ID, OrigPlaceholder)
			}
			for _, a := range []string{AnchorFallback, strings.Repeat("9", 18), strings.Repeat("a", 64)} {
				r := p
				r.Value = strings.ReplaceAll(p.Value, OrigPlaceholder, a)
				r.Control = strings.ReplaceAll(p.Control, OrigPlaceholder, a)
				for _, problem := range review(r) {
					t.Error(problem)
				}
			}
		}
	}
}

// TestAnchorShapes: {orig} is the parameter's own value only when it has the
// payload's shape; quotes, spaces, semicolons, parentheses, comments and
// anything long fall back to 1, so the sent text is the reviewed text around
// one literal operand.
func TestAnchorShapes(t *testing.T) {
	cases := []struct {
		kind, raw, want string
	}{
		{AnchorNumber, "id=3", "3"},
		{AnchorNumber, "id=0042", "0042"},
		{AnchorNumber, "id=abc", "1"},
		{AnchorNumber, "id=3%20OR%201", "1"},
		{AnchorNumber, "id=-3", "1"},
		{AnchorNumber, "id=" + strings.Repeat("9", 19), "1"},
		{AnchorNumber, "other=3", "1"},
		{AnchorNumber, "id=", "1"},
		{AnchorWord, "id=bo@av-sqli2.lab.test", "bo@av-sqli2.lab.test"},
		{AnchorWord, "id=hello-world_2", "hello-world_2"},
		{AnchorWord, "id=a'b", "1"},
		{AnchorWord, "id=a%22b", "1"},
		{AnchorWord, "id=a%20b", "1"},
		{AnchorWord, "id=a;b", "1"},
		{AnchorWord, "id=sleep(5)", "1"},
		{AnchorWord, "id=a--", "1"},
		{AnchorWord, "id=a/*", "1"},
		{AnchorWord, "id=" + strings.Repeat("a", 65), "1"},
		{"", "id=3", "1"},
	}
	for _, c := range cases {
		u, _ := url.Parse("https://example.test/p?" + c.raw)
		if got := anchor(c.kind, u, "id"); got != c.want {
			t.Errorf("anchor(%q, %q) = %q, want %q", c.kind, c.raw, got, c.want)
		}
	}
	p, _ := PayloadByID("sqli.bool.num.orig")
	u, _ := url.Parse("https://example.test/review?id=3&x=y")
	if got := Probe("active_sqli", u, "id", p).url().Query().Get("id"); got != "3 AND 7=7" {
		t.Errorf("probe sends id=%q, want %q", got, "3 AND 7=7")
	}
	if got := ControlProbe("active_sqli", u, "id", p).Sent(); got != "3 AND 7=8" {
		t.Errorf("control sends %q, want %q", got, "3 AND 7=8")
	}
}

// TestReviewRulesCatchHarmful proves the rules above reject what they must.
func TestReviewRulesCatchHarmful(t *testing.T) {
	bad := []Payload{
		{ID: "a", Module: "m", In: InQuery, Why: "x", Value: "1'; DROP TABLE users--"},
		{ID: "b", Module: "m", In: InQuery, Why: "x", Value: "1' AND SLEEP(5)--"},
		{ID: "c", Module: "m", In: InQuery, Why: "x", Value: "<script>alert(1)</script>"},
		{ID: "d", Module: "m", In: InQuery, Why: "x", Value: "<img src=x onerror=alert(1)>"},
		{ID: "e", Module: "m", In: InQuery, Why: "x", Value: "http://169.254.169.254/latest/meta-data/"},
		{ID: "f", Module: "m", In: InQuery, Why: "x", Value: "https://evil.example/"},
		{ID: "g", Module: "m", In: InQuery, Why: "x", Value: "1 UNION SELECT 1 INTO OUTFILE '/tmp/x'"},
	}
	for _, b := range bad {
		if len(review(b)) == 0 {
			t.Errorf("the review rules accepted %q", b.Value)
		}
	}
}

// TestCmdiPayloadsEchoOnly: an OS-command-injection payload may run nothing but
// echo of a computed marker. After removing the reviewed separators and the
// arithmetic, the only word left that could be a command is "echo" (ADR-0008 §5:
// the payload must not read, write, fetch or wait).
func TestCmdiPayloadsEchoOnly(t *testing.T) {
	bt := "`"
	shape := regexp.MustCompile(`^(\||&|\n|\$\(|` + bt + `)echo gh7c\$\(\(7\*19[13]\)\)x(\)|` + bt + `)?$`)
	n := 0
	for _, p := range Payloads {
		if p.Module != "active_cmdi" {
			continue
		}
		n++
		for _, v := range []string{p.Value, p.Control} {
			if !shape.MatchString(v) {
				t.Errorf("%s: %q is not a reviewed echo-only command-injection probe", p.ID, v)
			}
		}
	}
	if n == 0 {
		t.Error("no active_cmdi payloads found")
	}
}

// TestSstiPayloadsArithmeticOnly: a template-injection payload may evaluate
// nothing but 7*191 or 7*193 inside one engine family's delimiters.
func TestSstiPayloadsArithmeticOnly(t *testing.T) {
	shape := regexp.MustCompile(`^gh7s(\{\{7\*19[13]\}\}|\$\{7\*19[13]\}|<%=7\*19[13]%>|#\{7\*19[13]\})x$`)
	n := 0
	for _, p := range Payloads {
		if p.Module != "active_ssti" {
			continue
		}
		n++
		for _, v := range []string{p.Value, p.Control} {
			if !shape.MatchString(v) {
				t.Errorf("%s: %q is not a reviewed arithmetic-only template probe", p.ID, v)
			}
		}
	}
	if n == 0 {
		t.Error("no active_ssti payloads found")
	}
}

// GraphQL payloads (ADR-0008 §5, GraphQL amendment): a document is a plain
// shorthand query (braces and names only: no argument, no variable, never the
// mutation or subscription keyword); a variable value is a word with quotes at
// most, never GraphQL syntax (it is data: graphql.go builds the query text).
func TestGraphqlPayloadsQueryOnly(t *testing.T) {
	doc := regexp.MustCompile(`^\{[A-Za-z_{} ]+\}$`)
	val := regexp.MustCompile(`^[A-Za-z0-9']{1,32}$`)
	n := 0
	for _, p := range Payloads {
		if p.Module != "active_graphql" {
			continue
		}
		n++
		v := strings.ToLower(p.Value)
		switch p.In {
		case InGraphQL:
			if !doc.MatchString(p.Value) || strings.Contains(v, "mutation") || strings.Contains(v, "subscription") {
				t.Errorf("%s: not a plain read-only query: %q", p.ID, p.Value)
			}
		case InGraphQLVar:
			if !val.MatchString(p.Value) {
				t.Errorf("%s: not a plain word with quotes: %q", p.ID, p.Value)
			}
		default:
			t.Errorf("%s: placement %q is not a GraphQL placement", p.ID, p.In)
		}
	}
	if n == 0 {
		t.Error("no active_graphql payloads found")
	}
}

// TestCRLFPayloadsAddOneInertHeader: the active_crlf catalogue exists, every
// entry has the CRLF shape, and the review refuses the shapes that could harm a
// visitor or a cache.
func TestCRLFPayloadsAddOneInertHeader(t *testing.T) {
	n := 0
	for _, p := range Payloads {
		if p.Module != "active_crlf" {
			continue
		}
		n++
		if !crlfShape(p) {
			t.Errorf("%s: not the CRLF shape: %q / %q", p.ID, p.Value, p.Control)
		}
	}
	if n == 0 {
		t.Error("no active_crlf payloads found")
	}
	tail := CRLFHeader + ": " + CRLFMark
	for name, bad := range map[string]Payload{
		"empty line":     {Value: "gh7q\r\n\r\n" + tail, Control: "gh7q " + tail},
		"two headers":    {Value: "gh7q\r\n" + tail + "\r\n" + tail, Control: "gh7q " + tail},
		"set-cookie":     {Value: "gh7q\r\nSet-Cookie: a=b", Control: "gh7q Set-Cookie: a=b"},
		"break in ctl":   {Value: "gh7q\r\n" + tail, Control: "gh7q\n" + tail},
		"other module":   {Module: "active_xss", Value: "gh7q\r\n" + tail, Control: "gh7q " + tail},
		"bare cr":        {Value: "gh7q\r" + tail, Control: "gh7q " + tail},
		"trailing break": {Value: "gh7q\r\n" + tail + "\r\n", Control: "gh7q " + tail},
	} {
		bad.ID, bad.In, bad.Why = "bad."+name, InQuery, "test"
		if bad.Module == "" {
			bad.Module = "active_crlf"
		}
		if len(review(bad)) == 0 {
			t.Errorf("%s: review accepted %q", name, bad.Value)
		}
	}
}
