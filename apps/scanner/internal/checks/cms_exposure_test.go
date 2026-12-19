package checks

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const wpHome = `<!doctype html><html><head><meta name="generator" content="WordPress 6.8.3" /><link rel='stylesheet' href='/wp-includes/a.css'></head><body></body></html>`

func answer(status int, contentType, body string, headers ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// cmsSite serves home at / and the REST users answer at /?rest_route=...
func cmsSite(t *testing.T, home string, users http.HandlerFunc, routes map[string]http.HandlerFunc) (string, *[]string) {
	t.Helper()
	asked := &[]string{}
	if routes == nil {
		routes = map[string]http.HandlerFunc{}
	}
	routes["/"] = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" && users != nil {
			users(w, r)
			return
		}
		answer(200, "text/html", home)(w, r)
	}
	inner := siteHandler(false, routes)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*asked = append(*asked, r.Method+" "+r.URL.RequestURI())
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server.URL, asked
}

func TestCMSExposureWordPress(t *testing.T) {
	quietHome := `<html><head><script src="/wp-content/themes/x/a.js"></script></head></html>`
	jsonType := "application/json; charset=UTF-8"
	list := answer(200, jsonType, `[{"slug":"hasan-editor"}]`, "X-WP-Total", "3")
	xmlrpc := answer(405, "text/plain;charset=UTF-8", "XML-RPC server accepts POST requests only.")
	log := answer(200, "text/plain", "[19-Dec-2026 10:11:12 UTC] PHP Warning:  token=hunter2hunter2 in /var/www/x.php on line 3\n")
	cases := []struct {
		name, home string
		users      http.HandlerFunc
		routes     map[string]http.HandlerFunc
		keys       []string
	}{
		{"everything open", wpHome, list, map[string]http.HandlerFunc{"/xmlrpc.php": xmlrpc, "/wp-content/debug.log": log},
			[]string{"cms_version_disclosed", "wp_debug_log_exposed", "wp_users_listed", "wp_xmlrpc_reachable"}},
		{"all closed", quietHome, answer(401, jsonType, `{"code":"rest_user_cannot_view"}`), map[string]http.HandlerFunc{"/xmlrpc.php": answer(403, "text/html", "no")}, nil},
		{"the home page answers the REST address", quietHome, nil, nil, nil},
		{"empty list", quietHome, answer(200, jsonType, `[]`, "X-WP-Total", "0"), nil, nil},
		{"a list that is not WordPress'", quietHome, answer(200, jsonType, `[{"slug":"a"}]`), nil, nil},
		{"an error page quoting the sentence", quietHome, nil, map[string]http.HandlerFunc{"/xmlrpc.php": answer(405, "text/html", "<p>XML-RPC server accepts POST requests only.</p>")}, nil},
		{"a log address that serves a page", quietHome, nil, map[string]http.HandlerFunc{"/wp-content/debug.log": answer(200, "text/html", "<html>\n[19-Dec-2026 10:11:12 UTC] PHP Warning: x\n")}, nil},
		{"a text file that is no log", quietHome, nil, map[string]http.HandlerFunc{"/wp-content/debug.log": answer(200, "text/plain", "nothing here")}, nil},
		{"version without a number", strings.Replace(wpHome, " 6.8.3", "", 1), nil, nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url, asked := cmsSite(t, tc.home, tc.users, tc.routes)
			fs := run(t, CMSExposure{}, url)
			requireKeys(t, fs, tc.keys...)
			if len(*asked) != 4 {
				t.Errorf("requests = %v, want 4", *asked)
			}
			for _, f := range fs {
				if p := f.Evidence.RedactedPayload; strings.Contains(p, "hasan-editor") || strings.Contains(p, "hunter2") {
					t.Errorf("evidence keeps content: %s", p)
				}
			}
		})
	}
}

func TestCMSExposureOtherSystems(t *testing.T) {
	joomlaHome := `<html><head><meta content="Joomla! - Open Source Content Management" name="generator"></head></html>`
	manifest := `<?xml version="1.0" encoding="UTF-8"?><extension type="file" method="upgrade"><name>files_joomla</name><version>5.4.1</version></extension>`
	url, asked := cmsSite(t, joomlaHome, nil, map[string]http.HandlerFunc{joomlaPath: answer(200, "text/xml", manifest)})
	fs := run(t, CMSExposure{}, url)
	requireKeys(t, fs, "cms_version_disclosed")
	if fs[0].Params["product"] != "Joomla" || fs[0].Params["version"] != "5.4.1" || len(*asked) != 2 {
		t.Errorf("params %v, requests %v", fs[0].Params, *asked)
	}
	for name, body := range map[string]string{
		"another extension": strings.Replace(manifest, "files_joomla", "mod_menu", 1),
		"a page":            "<html>5.4.1</html>",
		"no version":        strings.Replace(manifest, "5.4.1", "x", 1),
	} {
		url, _ := cmsSite(t, joomlaHome, nil, map[string]http.HandlerFunc{joomlaPath: answer(200, "text/xml", body)})
		if fs := run(t, CMSExposure{}, url); len(fs) != 0 {
			t.Errorf("%s: %v", name, fs)
		}
	}
	// not a CMS, or only writing about one: nothing beyond the home page is requested
	for _, home := range []string{
		`<html><title>Shop</title></html>`,
		`<html><pre>&lt;meta name="generator" content="WordPress 6.8.3"&gt; in /wp-content/themes</pre></html>`,
		`<html><head><meta name="description" content="WordPress 6.8.3"></head></html>`,
	} {
		url, asked := cmsSite(t, home, nil, nil)
		requireKeys(t, run(t, CMSExposure{}, url))
		if len(*asked) != 1 {
			t.Errorf("%s: requests = %v", home, *asked)
		}
	}
}
