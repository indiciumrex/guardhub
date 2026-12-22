package checks

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hksolutions/guardhub/apps/scanner/internal/labfixture"
)

// oidcSite serves a discovery document at path (with {origin} filled in) and a
// key set at /keys, over https, and records what was asked.
func oidcSite(t *testing.T, path, doc, keys string) (string, *[]string) {
	t.Helper()
	asked := &[]string{}
	var origin string
	fill := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			answer(200, "application/json", strings.ReplaceAll(body, "{origin}", origin))(w, r)
		}
	}
	inner := siteHandler(false, map[string]http.HandlerFunc{path: fill(doc), "/keys": fill(keys)})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*asked = append(*asked, r.Method+" "+r.URL.RequestURI())
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	origin = srv.URL
	return srv.URL, asked
}

func oidcDoc(change map[string]any) string {
	doc := map[string]any{
		"issuer": "{origin}", "authorization_endpoint": "{origin}/auth", "token_endpoint": "{origin}/token",
		"jwks_uri": "{origin}/keys", "code_challenge_methods_supported": []string{"S256", "plain"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	}
	for k, v := range change {
		if v == nil {
			delete(doc, k)
		} else {
			doc[k] = v
		}
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

func jwks(kinds ...string) string {
	var ks []string
	for _, k := range kinds {
		if !strings.HasPrefix(k, "{") {
			k = labfixture.MustSecret(k, "test-key")
		}
		ks = append(ks, k)
	}
	return `{"keys":[` + strings.Join(ks, ",") + `]}`
}

func TestOIDCConfig(t *testing.T) {
	const openid, oauth = "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"
	const realm = "/realms/master/.well-known/openid-configuration"
	const ed = `{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}` // RFC 8037 A.1
	cases := []struct {
		name, path, doc, keys string
		want                  []string
		requests              int
	}{
		{"good", openid, oidcDoc(nil), jwks("jwk_rsa"), nil, 2},
		{"rsa private", openid, oidcDoc(nil), jwks("jwk_rsa", "jwk_rsa_private"), []string{"oidc_private_key_published"}, 2},
		{"ec private", openid, oidcDoc(nil), jwks("jwk_ec_private"), []string{"oidc_private_key_published"}, 2},
		{"ed25519 private", openid, oidcDoc(nil), jwks(ed), []string{"oidc_private_key_published"}, 2},
		{"shared secret", openid, oidcDoc(nil), jwks("jwk_oct"), []string{"oidc_private_key_published"}, 2},
		{"short", openid, oidcDoc(nil), jwks("jwk_rsa_short"), []string{"oidc_weak_signing_key"}, 2},
		{"a d of another key", openid, oidcDoc(nil), jwks("jwk_rsa_false_d"), nil, 2},
		{"ed25519 with another x", openid, oidcDoc(nil), jwks(strings.Replace(ed, "11qY", "11qZ", 1)), nil, 2},
		{"filler secret", openid, oidcDoc(nil), jwks(`{"kty":"oct","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`), nil, 2},
		{"short encryption key", openid, oidcDoc(nil), jwks("jwk_rsa_short_enc"), nil, 2},
		{"junk keys", openid, oidcDoc(nil), `{"keys":[1,{"kty":"RSA"},{"kty":"RSA","n":"!","e":"AQAB","d":"x"},{"kty":"EC","crv":"P-256","d":"AA"}]}`, nil, 2},
		{"http token address", openid, oidcDoc(map[string]any{"token_endpoint": "http://shop.example/token"}), jwks("jwk_rsa"), []string{"oidc_endpoint_insecure"}, 2},
		{"http issuer only", openid, oidcDoc(map[string]any{"issuer": "http://127.0.0.1"}), jwks("jwk_rsa"), nil, 2},
		{"localhost leftover", openid, oidcDoc(map[string]any{"userinfo_endpoint": "http://localhost:8080/me"}), jwks("jwk_rsa"), nil, 2},
		{"plain only", openid, oidcDoc(map[string]any{"code_challenge_methods_supported": []string{"plain"}}), jwks("jwk_rsa"), []string{"oidc_pkce_s256_missing"}, 2},
		{"pkce not mentioned", openid, oidcDoc(map[string]any{"code_challenge_methods_supported": nil}), jwks("jwk_rsa"), nil, 2},
		{"pkce list empty", openid, oidcDoc(map[string]any{"code_challenge_methods_supported": []string{}}), jwks("jwk_rsa"), nil, 2},
		{"oauth metadata", oauth, oidcDoc(nil), jwks("jwk_rsa_short"), []string{"oidc_weak_signing_key"}, 3},
		{"another server's document", openid, oidcDoc(map[string]any{"issuer": "https://login.example.com", "token_endpoint": "http://login.example.com/t"}), jwks("jwk_rsa_private"), nil, 4},
		{"keys on another host", openid, oidcDoc(map[string]any{"jwks_uri": "https://login.example.com/keys"}), jwks("jwk_rsa_private"), nil, 1},
		{"no key address", openid, oidcDoc(map[string]any{"jwks_uri": nil}), "", nil, 1},
		{"not a login server", openid, `{"issuer":"{origin}"}`, "", nil, 4},
		{"a page", openid, "<html><body>" + oidcDoc(nil) + "</body></html>", "", nil, 4},
		{"keycloak realm", realm, oidcDoc(map[string]any{"issuer": "{origin}/realms/master", "token_endpoint": "http://shop.example/token"}), jwks("jwk_rsa"), []string{"oidc_endpoint_insecure"}, 4},
		{"keycloak before 17", "/auth" + realm, oidcDoc(map[string]any{"issuer": "{origin}/auth/realms/master"}), jwks("jwk_rsa_short"), []string{"oidc_weak_signing_key"}, 5},
		{"none for client authentication", openid, oidcDoc(map[string]any{"token_endpoint_auth_signing_alg_values_supported": []string{"RS256", "none"}}), jwks("jwk_rsa"), []string{"oidc_alg_none_advertised"}, 2},
		{"none for revocation", openid, oidcDoc(map[string]any{"revocation_endpoint_auth_signing_alg_values_supported": []string{"none"}, "introspection_endpoint_auth_signing_alg_values_supported": []string{"none", "ES256"}}), jwks("jwk_rsa"), []string{"oidc_alg_none_advertised"}, 2},
		{"none where it is allowed", openid, oidcDoc(map[string]any{"id_token_signing_alg_values_supported": []string{"RS256", "none"}, "request_object_signing_alg_values_supported": []string{"none", "RS256"},
			"token_endpoint_auth_methods_supported": []string{"none", "private_key_jwt"}, "token_endpoint_auth_signing_alg_values_supported": []string{"RS256", "None"}}), jwks("jwk_rsa"), nil, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url, asked := oidcSite(t, tc.path, tc.doc, tc.keys)
			fs := run(t, OIDCConfig{}, url)
			requireKeys(t, fs, tc.want...)
			if len(*asked) != tc.requests {
				t.Errorf("requests = %v, want %d", *asked, tc.requests)
			}
			for _, a := range *asked {
				if !strings.HasPrefix(a, "GET ") {
					t.Errorf("not a plain GET: %s", a)
				}
			}
		})
	}
}

// The private values must never reach the evidence or the parameters.
func TestOIDCConfigHidesPrivateValues(t *testing.T) {
	for _, kind := range []string{"jwk_rsa_private", "jwk_ec_private", "jwk_oct"} {
		raw := labfixture.MustSecret(kind, "kid-1")
		var k map[string]string
		if err := json.Unmarshal([]byte(raw), &k); err != nil {
			t.Fatal(err)
		}
		url, _ := oidcSite(t, "/.well-known/openid-configuration", oidcDoc(nil), jwks(raw))
		fs := run(t, OIDCConfig{}, url)
		requireKeys(t, fs, "oidc_private_key_published")
		all, _ := json.Marshal(fs[0])
		for _, member := range []string{"d", "k"} {
			if v := k[member]; v != "" && strings.Contains(string(all), v[:12]) {
				t.Errorf("%s: evidence shows the private value", kind)
			}
		}
		if !strings.Contains(fs[0].Evidence.RedactedPayload, "kid-1") {
			t.Errorf("%s: evidence does not name the key: %s", kind, fs[0].Evidence.RedactedPayload)
		}
	}
}
