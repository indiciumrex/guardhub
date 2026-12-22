package checks

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

// The cookie values below were made by the real libraries (Flask 3.1.3, Django
// 5.2.20, cookie-signature, keygrip), not by this package's own arithmetic.
func TestWeakSigningKeysCookies(t *testing.T) {
	cases := []struct {
		name, framework, key string
		cookies              []string
	}{
		{"flask tutorial key", "Flask", "session_key_known", []string{"session=eyJ1c2VyX2lkIjo3fQ.aybXfA.eZzG1tDW-BGcqd3Gw4-3CiAfNFk; HttpOnly; Path=/"}},
		{"flask quickstart key (raw bytes)", "Flask", "session_key_known", []string{"session=eyJ1c2VyX2lkIjo3fQ.aybXfA.f9JHC9DZxUbB0MpKnnhxjnC3PIE"}},
		{"flask compressed", "Flask", "session_key_known", []string{"session=.eJyrVkpOLCpRsopWyixJzVXSGaUGLxVbCwBE5ILx.aybXfA.cUM-9TkpSs08500UyPsBcq8VLPM"}},
		{"flask own key", "", "", []string{"session=eyJ1c2VyX2lkIjo3fQ.aybXfA.qZN6Iryi9o_w0Eo2yJfKMUq6S18"}},
		{"django", "Django", "session_key_known", []string{"sessionid=eyJfYXV0aF91c2VyX2lkIjoiNyJ9:1xezsa:iTrKdFeuMytziSvDa5bF22gBR9l_qB_mD0ZlRsh0FGU; Path=/"}},
		{"django compressed", "Django", "session_key_known", []string{"sessionid=.eJyrVkpOLCpRsopWyixJzVXSGaUGLxVbCwBE5ILx:1xezsa:yjXZ5Z9zm6xN1p2T-auo_F0lBnR9bXQsaMSTblwcz88"}},
		{"django sha-1", "Django", "session_key_known", []string{"sessionid=eyJfYXV0aF91c2VyX2lkIjoiNyJ9:1xezsa:lOpeE6xCclF66-wtgkKnOrLN2AA"}},
		{"django own key", "", "", []string{"sessionid=eyJfYXV0aF91c2VyX2lkIjoiNyJ9:1xezsa:G9s8qKX79LUb-IZ1f18VVjegox4TbY9rpLLzvfdwhqY"}},
		{"django value that is not a session", "", "", []string{"invite=eyJhIjoxfQ:1xezsa:kCm4aFmMUBm3UYMTeG2fh5COzaHWPbiWUl9gPPxBo9g"}},
		{"express-session", "Express", "session_id_key_known", []string{"connect.sid=s%3AZk3v0c9mXr5Yt8Qw1Lp7.qkpvUJOsIfs3rde7mmVjhJhNlDbN1DqmulbNa2ozXqU; Path=/"}},
		{"mongo-express image default", "Express", "session_id_key_known", []string{"mongo-express=s%3AZk3v0c9mXr5Yt8Qw1Lp7.oyVFeKJvcMWG34iPgUZ76JPridkryVyUNUBPgRV7pv0; Path=/"}},
		{"cookie-parser, escaped signature", "Express", "session_id_key_known", []string{"theme=s%3Ablue.Xh65PPgx75hlGPUXJwjyYr%2BMh6YaYI4B67IUkwGrgPM"}},
		{"express own key", "", "", []string{"connect.sid=s%3AZk3v0c9mXr5Yt8Qw1Lp7.BPkvSTka%2FJepglLVuhbuoY%2F9%2B8Sp71dfNE6udbnR3Ts"}},
		{"cookie-session", "cookie-session", "session_key_known", []string{"session=eyJ2aWV3cyI6MX0=; path=/", "session.sig=DJaPtrG-tmTnVr33fOWXqWGnVlw; path=/"}},
		{"cookie-session own key", "", "", []string{"session=eyJ2aWV3cyI6MX0=", "session.sig=JZvuj3bS_ivVIC1dEsxuhUfKO5Y"}},
		{"cookie-session without its signature", "", "", []string{"session=eyJ2aWV3cyI6MX0="}},
		{"cookie-session signature of another cookie", "", "", []string{"other=eyJ2aWV3cyI6MX0=", "other.sig=DJaPtrG-tmTnVr33fOWXqWGnVlw"}},
		{"rack session", "Rack", "session_key_known", []string{"rack.session=BAh7BkkiD3Nlc3Npb25faWQGOgZFVEkiRWFhYWFhYWFhYWFhYWFhYWFhYWFh%0AYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWEG%0AOwBUSSILdmlzaXRzBjsARmkG%0A--8acf0f07a39dc64bdb4d9fbd5b9c261ce064f6d4; path=/; secure; HttpOnly; SameSite=Lax"}},
		{"rack own key", "", "", []string{"rack.session=BAh7BkkiD3Nlc3Npb25faWQGOgZFVEkiRWFhYWFhYWFhYWFhYWFhYWFhYWFh%0AYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWEG%0AOwBUSSILdmlzaXRzBjsARmkG%0A--1d7b902ad5ce91ca74436190a448d2b60ac11677; path=/"}},
		{"rack-like, data not base64", "", "", []string{"x=hello%20world--bd3ef701d93457d85f7e18ca6ea0ca3c5306cda1"}},
		{"signature changed by one character", "", "", []string{"session=eyJ1c2VyX2lkIjo3fQ.aybXfA.eZzG1tDW-BGcqd3Gw4-3CiAfNFo"}},
		{"unsigned", "", "", []string{"sid=lab", "a=", "=b", "x=1.2.3", "y=a:b:c", "z=s%3Aa.b", "w=s%3A%zz", "v=..", "u=::"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := run(t, WeakSigningKeys{}, cookieSite(t, tc.cookies...))
			if tc.key == "" {
				requireKeys(t, fs)
				return
			}
			requireKeys(t, fs, tc.key)
			name, rest, _ := strings.Cut(tc.cookies[0], "=")
			value, _, _ := strings.Cut(rest, ";")
			if fs[0].Params["framework"] != tc.framework || fs[0].Params["cookie_name"] != name {
				t.Errorf("params = %v", fs[0].Params)
			}
			if !strings.HasSuffix(fs[0].Evidence.Location, "/#set-cookie="+name) {
				t.Errorf("location = %s", fs[0].Evidence.Location)
			}
			if strings.Contains(fs[0].Evidence.RedactedPayload, value) {
				t.Errorf("evidence holds the whole cookie: %s", fs[0].Evidence.RedactedPayload)
			}
		})
	}
}

func testJWT(alg, key string) string {
	enc := base64.RawURLEncoding.EncodeToString
	msg := enc([]byte(`{"typ":"JWT","alg":"`+alg+`"}`)) + "." + enc([]byte(`{"sub":"7"}`))
	return msg + "." + enc(hmacWith(sha256.New, []byte(key), []byte(msg)))
}

func TestWeakSigningKeysJWT(t *testing.T) {
	cases := []struct {
		name, cookie string
		want         bool
	}{
		{"known key", "token=" + testJWT("HS256", "secret"), true},
		{"bearer prefix", "token=Bearer%20" + testJWT("HS256", "secret"), true},
		{"own key", "token=" + testJWT("HS256", "uQ0c7Jx2v9Yk4Lr8Nw1Zt6Bd3Fh5Gs"), false},
		{"signature length of another algorithm", "token=" + testJWT("HS512", "secret"), false},
		{"public-key algorithm", "token=" + testJWT("RS256", "secret"), false},
		{"unsigned token", "token=" + strings.Join(strings.Split(testJWT("none", "secret"), ".")[:2], ".") + ".", false},
	}
	for _, tc := range cases {
		fs := run(t, WeakSigningKeys{}, cookieSite(t, tc.cookie))
		if tc.want {
			requireKeys(t, fs, "jwt_key_known")
		} else {
			requireKeys(t, fs)
		}
	}
	// a token quoted in the page is documentation, not the site's own
	requireKeys(t, run(t, WeakSigningKeys{}, newCatchAll(t, "<!doctype html><pre>"+testJWT("HS256", "secret")+"</pre>")))
}

func TestWeakSigningKeysLoginPage(t *testing.T) {
	const flask = "session=eyJ1c2VyX2lkIjo3fQ.aybXfA.eZzG1tDW-BGcqd3Gw4-3CiAfNFk"
	cases := []struct {
		name, link string
		homeCookie bool
		hits       int // requests for /account/login
		keys       []string
	}{
		{"linked", `<a class="b" href="/account/login?next=/">Sign in</a>`, false, 1, []string{"session_key_known"}},
		{"same cookie on both pages is reported once", `<a href=/account/login>x</a>`, true, 1, []string{"session_key_known"}},
		{"no link: the page is not guessed", `<a href="/account">x</a>`, false, 0, nil},
		{"another site's login", `<a href="https://id.example.com/account/login">x</a>`, false, 0, nil},
		{"a word that only contains login", `<a href="/blogin/x">x</a><a href="/account/logins">x</a>`, false, 0, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hits := 0
			srv := site(t, false, map[string]http.HandlerFunc{
				"/": func(w http.ResponseWriter, _ *http.Request) {
					if tc.homeCookie {
						w.Header().Add("Set-Cookie", flask)
					}
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte("<!doctype html><body>" + tc.link))
				},
				"/account/login": func(w http.ResponseWriter, _ *http.Request) {
					hits++
					w.Header().Add("Set-Cookie", flask)
				},
			})
			requireKeys(t, run(t, WeakSigningKeys{}, srv.URL), tc.keys...)
			if hits != tc.hits {
				t.Errorf("login page requests = %d, want %d", hits, tc.hits)
			}
		})
	}
}

func TestKnownSigningKeysAreDistinct(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range knownSigningKeys {
		if k.key == "" || k.source == "" || seen[k.key] {
			t.Errorf("empty or repeated key %q", k.key)
		}
		seen[k.key] = true
	}
}
