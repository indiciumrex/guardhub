package checks

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/labfixture"
	"github.com/hksolutions/guardhub/apps/scanner/internal/repo"
)

// Every key-shaped value below comes from labfixture at test time: nothing
// JWT- or key-shaped is committed (gitleaks runs on every push).

func baasSec(kind, seed string) string { return labfixture.MustSecret(kind, seed) }

func TestBaaSServiceRoleFound(t *testing.T) {
	jwt := baasSec("supabase_service_role_jwt", "u1")
	sk := baasSec("supabase_secret_key", "u2")
	inline := baasSec("supabase_service_role_jwt", "u3")
	ref := baasSec("supabase_ref", "u1")
	srv := site(t, false, map[string]http.HandlerFunc{
		"/": html(`<!doctype html><title>App</title><script>window.SB={url:"https://` + ref + `.supabase.co",key:"` + inline + `"}</script>` +
			`<script src="/static/app.js"></script><script src="/static/admin.js"></script>`),
		"/static/app.js":   js(`const supabase=createClient("https://` + ref + `.supabase.co","` + jwt + `");const again="` + jwt + `";`),
		"/static/admin.js": js(`export const k = '` + sk + `';`),
	})
	fs := run(t, BaaSConfig{}, srv.URL)
	requireKeys(t, fs, "supabase_service_role_key_exposed", "supabase_service_role_key_exposed", "supabase_service_role_key_exposed")
	for _, f := range fs {
		if f.Severity != "critical" {
			t.Fatalf("severity %q", f.Severity)
		}
		for _, v := range []string{jwt, sk, inline} {
			if strings.Contains(f.Evidence.RedactedPayload, v) || strings.Contains(f.Evidence.Location, v) {
				t.Fatalf("an unmasked key in the evidence: %+v", f.Evidence)
			}
		}
	}
	byLoc := map[string]map[string]string{}
	for _, f := range fs {
		byLoc[f.Evidence.Location] = f.Params
	}
	if p := byLoc[srv.URL+"/static/app.js#supabase_service_role_jwt"]; p == nil || p["count"] != "1" || p["key_format"] != "service_role JWT" {
		t.Fatalf("bundle finding: %v", byLoc)
	}
	if p := byLoc[srv.URL+"/static/admin.js#supabase_secret_key"]; p == nil || p["key_format"] != "sb_secret_" {
		t.Fatalf("secret-key finding: %v", byLoc)
	}
	if byLoc[srv.URL+"/#supabase_service_role_jwt"] == nil {
		t.Fatalf("inline finding: %v", byLoc)
	}
}

func TestBaaSPublicByDesignNotReported(t *testing.T) {
	ref := baasSec("supabase_ref", "n1")
	srv := site(t, false, map[string]http.HandlerFunc{
		"/": html(`<!doctype html><title>App</title><script src="/static/app.js"></script>
<script>firebase.initializeApp({apiKey:"` + baasSec("firebase_api_key", "n2") + `",authDomain:"demo-app.firebaseapp.com",projectId:"demo-app",appId:"1:1234567890:web:abc"});</script>`),
		"/static/app.js": js(`createClient("https://` + ref + `.supabase.co","` + baasSec("supabase_anon_jwt", "n1") + `");
const pub="` + baasSec("supabase_publishable_key", "n3") + `";
const session={access_token:"` + baasSec("supabase_authenticated_jwt", "n4") + `"};
const old="` + baasSec("supabase_expired_service_role_jwt", "n5") + `";
const junk="` + baasSec("supabase_garbage_jwt", "n6") + `";
// Never ship the service_role key: use it on the server only. Docs: sb_secret_... and SUPABASE_SERVICE_ROLE_KEY.
const placeholder="sb_secret_xxxxxxxxxxxxxxxxxxxxxxxxxxxx";`),
	})
	requireKeys(t, run(t, BaaSConfig{}, srv.URL))
}

func TestServiceRoleJWTRules(t *testing.T) {
	now := time.Unix(1800000000, 0)
	if !serviceRoleJWT(baasSec("supabase_service_role_jwt", "r1"), now) {
		t.Fatal("service_role key not recognised")
	}
	if !serviceRoleJWT(baasSec("supabase_service_role_jwt_noexpiry", "r2"), now) {
		t.Fatal("a key without exp never expires")
	}
	for _, kind := range []string{"supabase_anon_jwt", "supabase_authenticated_jwt", "supabase_expired_service_role_jwt", "supabase_garbage_jwt"} {
		if serviceRoleJWT(baasSec(kind, "r3"), now) {
			t.Errorf("%s reported", kind)
		}
	}
	// past the fixture's exp (2033): expired, so no longer reported
	if serviceRoleJWT(baasSec("supabase_service_role_jwt", "r1"), time.Unix(2100000000, 0)) {
		t.Fatal("expired key reported")
	}
	// a valid key cut short (signature under 32 bytes) or with its signature removed
	tok := baasSec("supabase_service_role_jwt", "r4")
	parts := strings.Split(tok, ".")
	if serviceRoleJWT(parts[0]+"."+parts[1]+"."+parts[2][:20], now) || serviceRoleJWT(parts[0]+"."+parts[1]+".", now) {
		t.Fatal("truncated signature reported")
	}
}

func TestBaaSTokenBoundaries(t *testing.T) {
	tok := baasSec("supabase_service_role_jwt", "b1")
	sk := baasSec("supabase_secret_key", "b2")
	at := baasSec("supabase_access_token", "b3")
	for _, s := range []string{"x" + tok, "_" + tok, tok + ".more", "a." + tok, "my" + sk, "-" + sk, "my_" + at, at + "0", at[:43]} {
		srv := site(t, false, map[string]http.HandlerFunc{"/": html(`<!doctype html><title>x</title><script>var v="` + s + `"</script>`)})
		requireKeys(t, run(t, BaaSConfig{}, srv.URL))
	}
}

func TestBaaSKeysAreSingleOwner(t *testing.T) {
	// The single-owner rule: no js_secrets / repo_secrets rule matches a
	// Supabase key or Firebase web key, so baas_config alone reports them
	// and check-ids.json needs no "owner" hand-over. A new secret rule that
	// matches one of these fails here first.
	for _, kind := range labfixture.BaaSKinds() {
		v := baasSec(kind, "own")
		if hits := scanFileForSecrets(repo.File{Path: "static/app.js", Data: []byte(`const k = "` + v + `";` + "\n")}); len(hits) != 0 {
			t.Errorf("%s matched secret rule %s", kind, hits[0].rule)
		}
	}
}

func TestBaaSLeavesOtherSecretsToJSSecrets(t *testing.T) {
	// The other direction: Firebase's admin credential is a service account's
	// private key, and a Supabase database URL holds a password. js_secrets has
	// always reported both; baas_config must stay silent on them.
	sa := `{"type":"service_account","client_email":"a@demo.iam.gserviceaccount.com","private_key":"` +
		strings.ReplaceAll(baasSec("private_key", "sa"), "\n", `\n`) + `"}`
	srv := site(t, false, map[string]http.HandlerFunc{
		"/":              html(`<!doctype html><title>App</title><script src="/static/app.js"></script>`),
		"/static/app.js": js(`const sa=` + sa + `;`),
	})
	requireKeys(t, run(t, BaaSConfig{}, srv.URL))
	requireKeys(t, run(t, JSSecrets{}, srv.URL), "secret_in_javascript")
}

func TestBaaSAccessTokenFound(t *testing.T) {
	for i, infix := range []string{"", "oauth_", "v0_"} {
		tok := strings.Replace(baasSec("supabase_access_token", fmt.Sprint("at", i)), "sbp_", "sbp_"+infix, 1)
		srv := site(t, false, map[string]http.HandlerFunc{
			"/": html(`<!doctype html><title>App</title><script>const t="` + tok + `", sample="sbp_` + `0102030405060708091011121314151617181920"</script>`)})
		fs := run(t, BaaSConfig{}, srv.URL)
		requireKeys(t, fs, "supabase_access_token_exposed")
		if f := fs[0]; f.Severity != "critical" || f.Params["count"] != "1" || strings.Contains(f.Evidence.RedactedPayload, tok) {
			t.Fatalf("finding %+v", f)
		}
	}
}

func TestBaaSReadsOnlyTheSite(t *testing.T) {
	// The founder's ruling: the provider is never contacted. A stand-in for the
	// project is named in every way a page can name it, next to a working-looking
	// key; only the site's own files may be requested, with GET and no key.
	var touched atomic.Int32
	project := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { touched.Add(1) }))
	t.Cleanup(project.Close)
	key := baasSec("supabase_service_role_jwt", "own1")
	var mu sync.Mutex
	var asked []string
	note := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			asked = append(asked, r.Method+" "+r.URL.String())
			if strings.Contains(fmt.Sprint(r.Header), key) {
				t.Error("the key was sent")
			}
			mu.Unlock()
			h(w, r)
		}
	}
	srv := site(t, false, map[string]http.HandlerFunc{
		"/": note(html(`<!doctype html><title>App</title><link rel="preconnect" href="` + project.URL + `">` +
			`<script src="` + project.URL + `/sdk.js"></script><script src="/static/app.js"></script>`)),
		"/static/app.js": note(js(`createClient("` + project.URL + `","` + key + `");
//# sourceMappingURL=` + project.URL + `/app.js.map`)),
	})
	requireKeys(t, run(t, BaaSConfig{}, srv.URL), "supabase_service_role_key_exposed")
	if n := touched.Load(); n != 0 {
		t.Fatalf("the project was contacted %d times", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if got := strings.Join(asked, ","); got != "GET /,GET /static/app.js" {
		t.Fatalf("requests: %s", got)
	}
}

func TestBaaSNotAPage(t *testing.T) {
	srv := site(t, false, map[string]http.HandlerFunc{"/": js(`const k="` + baasSec("supabase_service_role_jwt", "np") + `"`)})
	requireKeys(t, run(t, BaaSConfig{}, srv.URL))
}

func TestBaaSLabFixtures(t *testing.T) {
	// The lab's ks-baas-* sites (test_corpus/ks), templates filled as ks-init
	// does, served locally: the scanner must report exactly the rules their
	// manifests expect (the lab and its oracle check the same end to end).
	want := map[string][]string{
		"baas-bundle":   {"/static/app.js#supabase_service_role_jwt"},
		"baas-inline":   {"/#supabase_service_role_jwt"},
		"baas-secret":   {"/static/app.js#supabase_secret_key"},
		"baas-token":    {"/static/app.js#supabase_access_token"},
		"baas-smap":     {"/static/app.min.js.map#supabase_service_role_jwt"},
		"baas-anon":     nil,
		"baas-firebase": nil,
		"baas-jwts":     nil,
		"baas-docs":     nil,
	}
	tmpl := regexp.MustCompile(`\{\{secret:([a-z_]+):([A-Za-z0-9_-]+)\}\}`)
	for name, locs := range want {
		root := filepath.Join("..", "..", "..", "..", "test_corpus", "ks", name)
		routes := map[string]http.HandlerFunc{}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			filled := tmpl.ReplaceAllStringFunc(string(b), func(m string) string {
				sub := tmpl.FindStringSubmatch(m)
				return labfixture.MustSecret(sub[1], sub[2])
			})
			rel, _ := filepath.Rel(root, p)
			rel = "/" + filepath.ToSlash(rel)
			if rel == "/index.html" {
				routes["/"] = html(filled)
			} else {
				routes[rel] = js(filled)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		srv := site(t, false, routes)
		var got []string
		for _, f := range run(t, BaaSConfig{}, srv.URL) {
			got = append(got, strings.TrimPrefix(f.Evidence.Location, srv.URL))
		}
		if strings.Join(got, ",") != strings.Join(locs, ",") {
			t.Errorf("%s: got %v, want %v", name, got, locs)
		}
	}
}

func TestBaaSHasuraAdminSecret(t *testing.T) {
	const real = "k7Qz2Lp9Xv4Rm8Tn3Wb6"
	pos := site(t, false, map[string]http.HandlerFunc{
		"/": html(`<!doctype html><title>App</title><script>window.cfg={headers:{"x-hasura-admin-secret":"` + real + `"}}</script>
<script src="/static/app.js"></script>`),
		"/static/app.js": text(`const c=new ApolloClient({headers:{'X-Hasura-Admin-Secret':'` + real + `'}});h.set("x-hasura-admin-secret", "Zr5Nq8Ws2Kd7Fy4Hm9Pc")`),
	})
	fs := run(t, BaaSConfig{}, pos.URL)
	requireKeys(t, fs, "hasura_admin_secret_exposed", "hasura_admin_secret_exposed")
	for _, f := range fs {
		if strings.Contains(f.Evidence.RedactedPayload, real) {
			t.Fatalf("evidence holds the secret: %s", f.Evidence.RedactedPayload)
		}
	}
	neg := site(t, false, map[string]http.HandlerFunc{
		"/": html(`<!doctype html><title>Docs</title><pre>headers: {"x-hasura-admin-secret": "` + real + `"}</pre>
<script src="/static/app.js"></script>`),
		"/static/app.js": text(`a={"x-hasura-admin-secret":"myadminsecretkey"};b={"x-hasura-admin-secret":process.env.HASURA_SECRET};` +
			"c={'x-hasura-admin-secret':`${secret}`};d={'x-hasura-admin-secret':'short1'};e={'x-hasura-admin-secret':'aaaaaaaaaaaaaaaa'};" +
			`f={"x-hasura-role":"` + real + `"};g={"x-hasura-admin-secret":"<YOUR_ADMIN_SECRET>"}`),
	})
	requireKeys(t, run(t, BaaSConfig{}, neg.URL))
}
