package active

import (
	"errors"
	"net/url"
	"sort"
	"strings"
)

// The POST lane (ADR-0008 §4 amendment). It exists only for the active_auth
// and active_forms checks and is deliberately tiny: a module cannot send
// arbitrary bytes, only an x-www-form-urlencoded submission built from (a) the
// fields a parsed form already carries (hidden tokens, defaults), (b) fixed
// catalogue values (never-registered usernames, inert injection markers, a
// fixed wrong password), and (c) for active_auth only, one consented test
// account's own credentials. Credential values are held for the scan only and
// never reach the request log or any evidence: the log records field names,
// not values.
//
// Submit caps (client-enforced, post.go + client.reserveForm): at most 3
// submissions per technique and form action, and at most 1 real-account
// submission per technique in the whole scan ("fixation:", "enum:", "reset:"):
// one real login, one wrong-password attempt and one reset request to the
// consented test account per scan, never more. The active_forms techniques
// ("forms.xss:", "forms.sqli:") never submit a real identity.

// Credentials is one consented test account's own login, used by the POST lane
// and nowhere else. The values never enter the request log, the scorecard or a
// finding. The zero value means "no real account": the auth check does not run.
type Credentials struct {
	Username string
	Password string
}

// Set reports whether both fields are present.
func (c Credentials) Set() bool { return c.Username != "" && c.Password != "" }

// postSpec is the assembled, immutable plan for one POST submission, built only
// by the constructors below.
type postSpec struct {
	fields  url.Values        // non-secret fields: logged by name, copied to the body
	secret  map[string]string // field -> secret value; NEVER logged, merged into the body at send
	formKey string            // technique-namespaced form key for the per-form submit caps
	real    bool              // uses the real test account's identity (at most one per form key)
	marker  string            // a non-secret id recorded (hashed) in the log in place of the body
}

func looksSecret(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "pass") || n == "pwd"
}

// formKeyFor builds a technique-namespaced key: the technique and the action
// path. Every form that submits to one action shares one cap, whatever page it
// was found on or which fields it carries.
func formKeyFor(tech string, action *url.URL) string {
	return tech + ":" + action.EscapedPath()
}

// baseFields copies a form's non-secret fields, refusing any that look like a
// secret field (those must come through creds) and the slots filled explicitly.
func baseFields(hidden url.Values, skip ...string) (url.Values, error) {
	skipped := map[string]bool{}
	for _, s := range skip {
		if s != "" {
			skipped[s] = true
		}
	}
	out := url.Values{}
	for k, vs := range hidden {
		if skipped[k] {
			continue
		}
		if looksSecret(k) {
			return nil, errors.New("active: a POST body may not carry a secret field as a plain value")
		}
		if len(vs) > 0 {
			out.Set(k, vs[0])
		}
	}
	return out, nil
}

// FixationLogin is the one real login (real username and password) of the
// session-fixation test: it carries a pre-login session cookie (sess) that the
// test watches for rotation. The credentials are secret.
func FixationLogin(module string, action *url.URL, hidden url.Values, userField, passField string, creds Credentials, sess *Session) (Request, error) {
	if module == "" || action == nil || userField == "" || passField == "" {
		return Request{}, errors.New("active: fixation login needs a module, action and field names")
	}
	if !creds.Set() {
		return Request{}, errors.New("active: fixation login needs real credentials")
	}
	fields, err := baseFields(hidden, userField, passField)
	if err != nil {
		return Request{}, err
	}
	spec := &postSpec{
		fields:  fields,
		secret:  map[string]string{userField: creds.Username, passField: creds.Password},
		formKey: formKeyFor("fixation", action),
		real:    true,
		marker:  "auth.fixation.login",
	}
	return Request{module: module, target: action, post: spec, session: sess}, nil
}

// EnumReal is the username-enumeration submit with the real account's username
// and the fixed wrong password: the real account's login never succeeds, so no
// session is created. The username is the account's own identifier (not a
// secret); it is still carried as the account's value, never from the
// catalogue, and is not logged (only field names are).
func EnumReal(module string, action *url.URL, hidden url.Values, userField, passField string, creds Credentials, wrongPass Payload) (Request, error) {
	if creds.Username == "" {
		return Request{}, errors.New("active: enumeration needs the test account's username")
	}
	return enumSubmit(module, action, hidden, userField, passField, creds.Username, wrongPass, true, "auth.enum.real")
}

// EnumProbe is a username-enumeration submit with a fixed, never-registered
// username (userPayload) and the fixed wrong password. No real identity.
func EnumProbe(module string, action *url.URL, hidden url.Values, userField, passField string, userPayload, wrongPass Payload) (Request, error) {
	mustCatalogued(module, userPayload)
	if userPayload.In != InBody {
		return Request{}, errors.New("active: a username probe must be an InBody payload")
	}
	return enumSubmit(module, action, hidden, userField, passField, userPayload.Value, wrongPass, false, "auth.enum.probe")
}

func enumSubmit(module string, action *url.URL, hidden url.Values, userField, passField, username string, wrongPass Payload, real bool, marker string) (Request, error) {
	if module == "" || action == nil || userField == "" || passField == "" {
		return Request{}, errors.New("active: enumeration needs a module, action and field names")
	}
	mustCatalogued(module, wrongPass)
	if wrongPass.In != InBody {
		return Request{}, errors.New("active: the wrong-password payload must be an InBody payload")
	}
	fields, err := baseFields(hidden, userField, passField)
	if err != nil {
		return Request{}, err
	}
	fields.Set(userField, username)
	fields.Set(passField, wrongPass.Value)
	spec := &postSpec{
		fields:  fields,
		secret:  map[string]string{},
		formKey: formKeyFor("enum", action),
		real:    real,
		marker:  marker,
	}
	return Request{module: module, target: action, post: spec}, nil
}

// ResetReal is a password-reset submit with the real account's own username:
// exactly one real reset request to the consented test account.
func ResetReal(module string, action *url.URL, hidden url.Values, userField string, creds Credentials) (Request, error) {
	if module == "" || action == nil || userField == "" {
		return Request{}, errors.New("active: reset submit needs a module, action and user field")
	}
	if creds.Username == "" {
		return Request{}, errors.New("active: reset submit needs the test account's username")
	}
	fields, err := baseFields(hidden, userField)
	if err != nil {
		return Request{}, err
	}
	fields.Set(userField, creds.Username)
	spec := &postSpec{
		fields:  fields,
		secret:  map[string]string{},
		formKey: formKeyFor("reset", action),
		real:    true,
		marker:  "auth.reset.real",
	}
	return Request{module: module, target: action, post: spec}, nil
}

// ResetProbe is a password-reset submit with a fixed, never-registered username.
func ResetProbe(module string, action *url.URL, hidden url.Values, userField string, userPayload Payload) (Request, error) {
	if module == "" || action == nil || userField == "" {
		return Request{}, errors.New("active: reset probe needs a module, action and user field")
	}
	mustCatalogued(module, userPayload)
	if userPayload.In != InBody {
		return Request{}, errors.New("active: a username probe must be an InBody payload")
	}
	fields, err := baseFields(hidden, userField)
	if err != nil {
		return Request{}, err
	}
	fields.Set(userField, userPayload.Value)
	spec := &postSpec{
		fields:  fields,
		secret:  map[string]string{},
		formKey: formKeyFor("reset", action),
		marker:  "auth.reset.probe",
	}
	return Request{module: module, target: action, post: spec}, nil
}

// formTechs are the active_forms techniques, each with its own cap namespace.
var formTechs = map[string]bool{"forms.xss": true, "forms.sqli": true}

// FormInject is one submit of the POST-form injection check (active_forms):
// the catalogued marker in the username/email field, the fixed wrong password
// in the password field (login forms only, passField != ""), and the form's own
// other fields. It carries no real identity (never a real submit), so no
// session or account can result: the login fails, the reset names no account.
// tech is "forms.xss" or "forms.sqli" (the per-form cap namespace).
func FormInject(module, tech string, action *url.URL, hidden url.Values, userField, passField string, marker, wrongPass Payload) (Request, error) {
	if module == "" || action == nil || userField == "" || !formTechs[tech] {
		return Request{}, errors.New("active: a form injection needs a module, a known technique, an action and a user field")
	}
	mustCatalogued(module, marker)
	if marker.In != InBody {
		return Request{}, errors.New("active: a form marker must be an InBody payload")
	}
	skip := []string{userField}
	if passField != "" {
		mustCatalogued(module, wrongPass)
		if wrongPass.In != InBody {
			return Request{}, errors.New("active: the wrong-password payload must be an InBody payload")
		}
		skip = append(skip, passField)
	}
	fields, err := baseFields(hidden, skip...)
	if err != nil {
		return Request{}, err
	}
	fields.Set(userField, marker.Value)
	if passField != "" {
		fields.Set(passField, wrongPass.Value)
	}
	spec := &postSpec{
		fields:  fields,
		secret:  map[string]string{},
		formKey: formKeyFor(tech, action),
		marker:  marker.ID,
	}
	return Request{module: module, target: action, post: spec}, nil
}

// body builds the exact wire bytes: non-secret fields with the secret values
// merged in. Called only inside the client, never logged.
func (s *postSpec) body() string {
	v := url.Values{}
	for k, vs := range s.fields {
		if len(vs) > 0 {
			v.Set(k, vs[0])
		}
	}
	for k, sv := range s.secret {
		v.Set(k, sv)
	}
	return v.Encode()
}

// loggedParam is the body's field names, sorted, with secret fields marked —
// the only thing about a POST body that reaches the request log.
func (s *postSpec) loggedParam() string {
	var names []string
	for k := range s.fields {
		names = append(names, k)
	}
	for k := range s.secret {
		names = append(names, k+"(secret)")
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}
