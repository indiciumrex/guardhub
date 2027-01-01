package active

// The payload catalogue (ADR-0008 §5). Every byte an active module may send
// is here, with the reason it is harmless. payloads_test.go enforces the
// do-no-harm rules on this list: no data-changing or locking SQL, no delays,
// no self-executing script, no destinations other than GuardHub's own
// canary (.invalid, never resolvable) or OOB names, at most 256 bytes. A new
// payload needs a second reviewer in its PR.
//
// {orig} (OrigPlaceholder) stands for the parameter's own value on the page,
// so a blind condition keeps the row the page shows ("3 AND 7=7" answers like
// "3"). Only this package fills it, from the target URL, and only with a value
// of the payload's Anchor shape (anchor.go); anything else becomes "1".

// Where a payload goes.
const (
	InQuery  = "query"  // the value of one query-string parameter
	InOrigin = "origin" // the Origin request header
	InBody   = "body"   // one field of an x-www-form-urlencoded POST body (auth lane only)
	// InGraphQL: a whole read-only GraphQL query document with no arguments, sent as the
	// query parameter of a GET or the "query" member of a JSON POST (graphql.go).
	InGraphQL = "graphql"
	// InGraphQLVar: the value of the one String/ID variable of a read-only GraphQL query the
	// active package builds itself (graphql.go): data only, never query text.
	InGraphQLVar = "graphqlvar"
)

// Payload is one reviewed probe value.
type Payload struct {
	ID      string
	Module  string // the active check that may send it
	In      string // InQuery or InOrigin
	Value   string // exact bytes ({oob}: the collaborator's per-probe URL)
	Control string // a harmless value of the same shape: a difference it also causes is no finding
	Why     string // why it cannot harm the target
	Anchor  string // "" or AnchorNumber/AnchorWord: what {orig} may be (anchor.go)
}

// CRLFHeader and CRLFMark: the one inert response header the CRLF payloads try to
// add (active_crlf). No browser, proxy or cache gives an X-Guardhub-* header meaning.
const (
	CRLFHeader = "X-Guardhub-Crlf"
	CRLFMark   = "gh7c1"
)

// CanaryHost never resolves (RFC 6761 .invalid): redirect and CORS probes
// name it, and nothing ever connects to it.
const CanaryHost = "gh-canary.invalid"

// OOBPlaceholder is the whole value of an OOB payload; it is replaced by the
// collaborator's unique URL for each probe (oob.go).
const OOBPlaceholder = "{oob}"

// OrigPlaceholder is replaced by the parameter's own value (anchor.go).
const OrigPlaceholder = "{orig}"

// The target's own origin, for the active_cors allow-list probes only:
// {scheme} is the request URL's scheme, {site} its host name (lowercase, no
// port) and {siteport} its host as browsers write it in Origin (with a
// non-default port). They only ever form an Origin header value: nothing is
// resolved or connected to, and payloads_test.go admits exactly the reviewed
// shapes (corsSiteHosts).
const (
	SchemePlaceholder   = "{scheme}"
	SitePlaceholder     = "{site}"
	SitePortPlaceholder = "{siteport}"
)

// Payloads is the catalogue.
var Payloads = []Payload{
	{
		ID: "xss.marker.tag", Module: "active_xss", In: InQuery,
		Value: `gh7x"'<ghx7 data-gh=1>`, Control: `gh7xplain`,
		Why: "an unknown, attribute-only tag: it shows whether < > \" ' come back unencoded; nothing executes",
	},
	{
		ID: "xss.marker.attr", Module: "active_xss", In: InQuery,
		Value: `gh7a" data-gh7a="1`, Control: `gh7aplain`,
		Why: "breaks out of a quoted attribute into an inert data- attribute; nothing executes",
	},
	{
		ID: "xss.marker.attr1", Module: "active_xss", In: InQuery,
		Value: `gh7b' data-gh7a='1`, Control: `gh7bplain`,
		Why: "the same inert data- attribute break-out for a single-quoted attribute; nothing executes",
	},
	{
		ID: "xss.marker.rawtext", Module: "active_xss", In: InQuery,
		Value: `gh7r--></script></textarea></title></style><ghx7 data-gh=1>`, Control: `gh7rplain`,
		Why: "closing tags only (comment, script, textarea, title, style), then the same inert unknown tag: shows whether a reflection inside those raw-text places can end them; no element is opened that runs or loads anything",
	},
	{
		ID: "xss.marker.unq", Module: "active_xss", In: InQuery,
		Value: `gh7u data-gh7a=1`, Control: `gh7uplain`,
		Why: "a space then the same inert data- attribute, for a value written into an unquoted attribute; nothing executes",
	},
	{
		ID: "sqli.quote", Module: "active_sqli", In: InQuery,
		Value: `gh'`, Control: `gh''`,
		Why: "a single quote (error-based): reading only; the doubled quote is the same length and valid SQL",
	},
	{
		ID: "sqli.dquote", Module: "active_sqli", In: InQuery,
		Value: `gh"`, Control: `gh""`,
		Why: "a double quote (error-based, for strings the query writes in double quotes): reading only; the doubled quote is the same length and valid",
	},
	{
		ID: "sqli.bool.orig", Module: "active_sqli", In: InQuery, Anchor: AnchorWord,
		Value: `{orig}' AND '7'='7`, Control: `{orig}' AND '7'='8`,
		Why: "a read-only boolean comparison after the page's own value (letters, digits, @ . _ - only, or 1); true and false variants must answer differently",
	},
	{
		ID: "sqli.bool.num.orig", Module: "active_sqli", In: InQuery, Anchor: AnchorNumber,
		Value: `{orig} AND 7=7`, Control: `{orig} AND 7=8`,
		Why: "a read-only numeric boolean comparison after the page's own number (digits only, or 1)",
	},
	{
		ID: "sqli.bool.dq.orig", Module: "active_sqli", In: InQuery, Anchor: AnchorWord,
		Value: `{orig}" AND "7"="7`, Control: `{orig}" AND "7"="8`,
		Why: "the read-only boolean comparison for a double-quoted string after the page's own value (letters, digits, @ . _ - only, or 1)",
	},
	{
		ID: "redirect.canary.abs", Module: "active_redirect", In: InQuery,
		Value: "https://" + CanaryHost + "/", Control: "/",
		Why: "names a host that never resolves; the Location header is read, never followed",
	},
	{
		ID: "redirect.canary.proto", Module: "active_redirect", In: InQuery,
		Value: "//" + CanaryHost + "/", Control: "/",
		Why: "protocol-relative variant of the canary; never followed",
	},
	{
		ID: "ssrf.oob.http", Module: "active_ssrf", In: InQuery,
		Value: OOBPlaceholder, Control: "",
		Why: "a unique name on GuardHub's own collaborator; only a fetch of it is recorded, nothing internal is named",
	},
	{
		ID: "cors.canary.origin", Module: "active_cors", In: InOrigin,
		Value: "https://" + CanaryHost, Control: "",
		Why: "an Origin header only; the answer's CORS headers are read",
	},
	{
		ID: "cors.null.origin", Module: "active_cors", In: InOrigin,
		Value: "null", Control: "",
		Why: "the null origin (sandboxed frames); headers only",
	},
	// A lax allow-list (prefix, suffix or any-subdomain match on the site's own name). Each is
	// one Origin header on a GET, exactly what a browser sends; no cookie, no body.
	{
		ID: "cors.prefix.origin", Module: "active_cors", In: InOrigin,
		Value: SchemePlaceholder + "://" + SitePlaceholder + "." + CanaryHost, Control: "",
		Why: "an Origin that only starts with the site's own origin, under GuardHub's never-resolvable .invalid canary; headers only",
	},
	{
		ID: "cors.suffix.origin", Module: "active_cors", In: InOrigin,
		Value: SchemePlaceholder + "://ghcanary" + SitePortPlaceholder, Control: "",
		Why: "an Origin whose host only ends with the site's own name (no dot before it); only an Origin header, never resolved or connected to",
	},
	{
		ID: "cors.subdomain.origin", Module: "active_cors", In: InOrigin,
		Value: SchemePlaceholder + "://gh-canary." + SitePortPlaceholder, Control: "",
		Why: "an Origin naming a subdomain of the site's own verified domain; only an Origin header, never resolved or connected to",
	},
	{
		ID: "traversal.rel", Module: "active_path_traversal", In: InQuery,
		Value: `../../../../../../../../etc/passwd`, Control: `etc/passwd`,
		Why: "parent-directory escapes to a world-readable system file; a read only — no write, no delay, names no host. The control has no escape, so it stays in the intended directory",
	},
	{
		ID: "traversal.abs", Module: "active_path_traversal", In: InQuery,
		Value: `/etc/passwd`, Control: `passwd`,
		Why: "an absolute path to the same world-readable file, for a parameter used as a whole path; read only. The control is a bare name that stays in the intended directory",
	},
	// OS command injection: every payload runs only `echo` with a shell-arithmetic marker; the
	// control is the same with another multiplier. No file is read, nothing written, no delay.
	{
		ID: "cmdi.pipe", Module: "active_cmdi", In: InQuery,
		Value: `|echo gh7c$((7*191))x`, Control: `|echo gh7c$((7*193))x`,
		Why: "pipes into echo of a computed marker; only echo runs, it prints a short string",
	},
	{
		ID: "cmdi.subst", Module: "active_cmdi", In: InQuery,
		Value: `$(echo gh7c$((7*191))x)`, Control: `$(echo gh7c$((7*193))x)`,
		Why: "command substitution of echo (also expands inside double quotes); only echo runs",
	},
	{
		ID: "cmdi.amp", Module: "active_cmdi", In: InQuery,
		Value: `&echo gh7c$((7*191))x`, Control: `&echo gh7c$((7*193))x`,
		Why: "a background separator followed by echo of a computed marker; only echo runs",
	},
	{
		ID: "cmdi.nl", Module: "active_cmdi", In: InQuery,
		Value: "\necho gh7c$((7*191))x", Control: "\necho gh7c$((7*193))x",
		Why: "a newline (a new shell command) followed by echo of a computed marker; only echo runs",
	},
	{
		ID: "cmdi.backtick", Module: "active_cmdi", In: InQuery,
		Value: "`echo gh7c$((7*191))x`", Control: "`echo gh7c$((7*193))x`",
		Why: "backtick substitution of echo; only echo runs",
	},
	// Server-side template injection: arithmetic inside one engine family's delimiters around a
	// marker; the control uses another multiplier. Nothing but arithmetic is evaluated.
	{
		ID: "ssti.curly", Module: "active_ssti", In: InQuery,
		Value: `gh7s{{7*191}}x`, Control: `gh7s{{7*193}}x`,
		Why: "Jinja2/Twig/Nunjucks-style expression of plain arithmetic; nothing else is evaluated",
	},
	{
		ID: "ssti.dollar", Module: "active_ssti", In: InQuery,
		Value: `gh7s${7*191}x`, Control: `gh7s${7*193}x`,
		Why: "Freemarker/Mako/EL-style expression of plain arithmetic; nothing else is evaluated",
	},
	{
		ID: "ssti.erb", Module: "active_ssti", In: InQuery,
		Value: `gh7s<%=7*191%>x`, Control: `gh7s<%=7*193%>x`,
		Why: "ERB/EJS-style output tag of plain arithmetic; nothing else is evaluated",
	},
	{
		ID: "ssti.hash", Module: "active_ssti", In: InQuery,
		Value: `gh7s#{7*191}x`, Control: `gh7s#{7*193}x`,
		Why: "Ruby/Pug-style interpolation of plain arithmetic; nothing else is evaluated",
	},
	// CRLF / HTTP header injection (active_crlf): a word, a line break, and one inert header of
	// GuardHub's own (CRLFHeader: CRLFMark). A server that writes the parameter into a response
	// header unsanitised splits the line and sends that extra header back; the control is the
	// same text with a space for the line break, so a server that merely echoes the text cannot
	// match. One break only, never an empty line (no second response, no body), never a header
	// a browser or cache acts on (no Set-Cookie, Location, Content-*, Cache-Control...), and the
	// request URL itself carries the payload, so no cache key of anyone else's page can hold it.
	{
		ID: "crlf.crlf", Module: "active_crlf", In: InQuery,
		Value: "gh7q\r\n" + CRLFHeader + ": " + CRLFMark, Control: "gh7q " + CRLFHeader + ": " + CRLFMark,
		Why: "CR LF and one inert X- header of GuardHub's own: shows whether the value can start a new response header; no empty line, nothing a browser or cache acts on",
	},
	{
		ID: "crlf.lf", Module: "active_crlf", In: InQuery,
		Value: "gh7q\n" + CRLFHeader + ": " + CRLFMark, Control: "gh7q " + CRLFHeader + ": " + CRLFMark,
		Why: "a bare LF (servers that strip only CR) and the same inert header; no empty line, nothing a browser or cache acts on",
	},
	// GraphQL injection (active_graphql, ADR-0008 §4 GraphQL lane and §5): one read-only
	// introspection query for the query root's fields and their arguments, then, for a String or
	// ID argument of a query field, the same three values the POST-form check uses: a plain word,
	// the word with one quote (error-based), and the word with the quote doubled (a valid SQL
	// string, the control). The values go into a GraphQL variable of a query the active package
	// builds from validated names (graphql.go): never query text, never a mutation or
	// subscription, no boolean or tautology condition.
	{
		ID: "graphql.schema", Module: "active_graphql", In: InGraphQL,
		Value:   `{__schema{queryType{name fields{name args{name type{kind name ofType{kind name}}}type{kind ofType{kind ofType{kind ofType{kind}}}}}}}}`,
		Control: "",
		Why:     "a read-only introspection query for the query root's field names, their argument names and types, and the kind of what they return; GraphQL queries cannot change data, only mutations can, and none is sent",
	},
	{
		ID: "graphql.sqli.base", Module: "active_graphql", In: InGraphQLVar,
		Value: "gh7q", Control: "",
		Why: "a plain word as a String/ID argument of a read-only query: the baseline answer",
	},
	{
		ID: "graphql.sqli.quote", Module: "active_graphql", In: InGraphQLVar,
		Value: "gh7q'", Control: "",
		Why: "the same word with one single quote (error-based): reading only, no condition, no comment",
	},
	{
		ID: "graphql.sqli.ctl", Module: "active_graphql", In: InGraphQLVar,
		Value: "gh7q''", Control: "",
		Why: "the same word with the quote doubled: a valid SQL string, the harmless control for the quote",
	},
	// Auth (POST lane, ADR-0008 §4 amendment): the two fixed, never-registered usernames the
	// username/reset enumeration probes submit, and the fixed wrong password used with every
	// enumeration submit. They name GuardHub's own canary (.invalid, never a real inbox), carry
	// no markup, no SQL and no separators, and change nothing: a login/reset with an account that
	// does not exist cannot create, read or alter data. The real test account's own credentials
	// are never catalogued — they come from the per-scan Credentials and are never logged.
	{
		ID: "auth.user.absent1", Module: "active_auth", In: InBody,
		Value: "gh7-absent-a1@user.gh-canary.invalid", Control: "",
		Why: "a syntactically valid but never-registered username (GuardHub canary, .invalid); submitting it only makes the login or reset form answer 'no such account'",
	},
	{
		ID: "auth.user.absent2", Module: "active_auth", In: InBody,
		Value: "gh7-absent-b2@user.gh-canary.invalid", Control: "",
		Why: "a second never-registered username, different from the first, so the two agreeing is the stability control for enumeration; same canary, changes nothing",
	},
	{
		ID: "auth.pass.wrong", Module: "active_auth", In: InBody,
		Value: "gh7-not-a-valid-password-Zx9q", Control: "",
		Why: "a fixed wrong password sent with every enumeration submit so no real session is ever created; it is not a credential of any account",
	},
	// POST-form injection (active_forms, POST lane, ADR-0008 §4 amendment): the values the check
	// puts into the username/email field of one login form and one reset form. They are the same
	// inert markers and read-only quotes as the GET checks, sent as a never-registered identity
	// with the fixed wrong password: the login fails and the reset names no account, so nothing is
	// created, stored or changed. No boolean or tautology payload is sent (a true condition in a
	// login query could sign someone in).
	{
		ID: "forms.xss.tag", Module: "active_forms", In: InBody,
		Value: `gh7x"'<ghx7 data-gh=1>`, Control: "",
		Why: "an unknown, attribute-only tag as a username: it shows whether < > \" ' come back unencoded; nothing executes",
	},
	{
		ID: "forms.xss.attr", Module: "active_forms", In: InBody,
		Value: `gh7a" data-gh7a="1`, Control: "",
		Why: "breaks out of a quoted attribute (a form re-filled with the username) into an inert data- attribute; nothing executes",
	},
	{
		ID: "forms.sqli.base", Module: "active_forms", In: InBody,
		Value: "gh7-forms@user." + CanaryHost, Control: "",
		Why: "a never-registered username on GuardHub's canary (.invalid): the baseline answer of the form",
	},
	{
		ID: "forms.sqli.quote", Module: "active_forms", In: InBody,
		Value: "gh7-forms@user." + CanaryHost + "'", Control: "",
		Why: "the same username with one single quote (error-based): reading only, no condition, no comment",
	},
	{
		ID: "forms.sqli.ctl", Module: "active_forms", In: InBody,
		Value: "gh7-forms@user." + CanaryHost + "''", Control: "",
		Why: "the same username with the quote doubled: a valid SQL string, the harmless control for the quote",
	},
	{
		ID: "forms.pass.wrong", Module: "active_forms", In: InBody,
		Value: "gh7-not-a-valid-password-Zx9q", Control: "",
		Why: "the fixed wrong password sent with every login-form submit so no session is ever created; it is not a credential of any account",
	},
}

// PayloadByID returns the catalogue entry with id.
func PayloadByID(id string) (Payload, bool) {
	for _, p := range Payloads {
		if p.ID == id {
			return p, true
		}
	}
	return Payload{}, false
}
