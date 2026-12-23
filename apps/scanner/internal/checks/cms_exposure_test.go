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
	quietHome := `<html><head><script src="/wp-includes/js/a.js"></script></head></html>`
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
			fs := run(t, cmsCheck(t), url)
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
	fs := run(t, cmsCheck(t), url)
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
		if fs := run(t, cmsCheck(t), url); len(fs) != 0 {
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
		requireKeys(t, run(t, cmsCheck(t), url))
		if len(*asked) != 1 {
			t.Errorf("%s: requests = %v", home, *asked)
		}
	}
}

// cmsCheck: cms_exposure with an OSV stand-in holding WordPress records.
func cmsCheck(t *testing.T) CMSExposure {
	t.Helper()
	lastAffected := func(id, eco, name, last string) map[string]any {
		r := osvRecord(id, eco, name, "", "")
		r["affected"].([]any)[0].(map[string]any)["ranges"] = []any{map[string]any{"type": "ECOSYSTEM",
			"events": []map[string]string{{"introduced": "0"}, {"last_affected": last}}}}
		return r
	}
	git := osvRecord("CVE-2099-0003", "WordPress:Plugin", "gitonly", "HIGH", "")
	git["affected"].([]any)[0].(map[string]any)["ranges"] = []any{map[string]any{"type": "GIT", "events": []map[string]string{{"introduced": "0"}, {"fixed": "7bb6134da7917fef23cd185831574c264fe6b1f0"}}}}
	return CMSExposure{OSV: fakeOSV(t,
		map[string][]string{
			"WordPress:Core|wordpress|":        {"CVE-2099-0001"},
			"WordPress|wordpress|":             {"CVE-2099-0002", "CVE-2099-0001"},
			"WordPress:Plugin|contact-form-7|": {"CVE-2099-0010", "CVE-2099-0011"},
			"WordPress:Plugin|wpforms-lite|":   {"CVE-2099-0020"},
			"WordPress:Plugin|gitonly|":        {"CVE-2099-0003"},
			"WordPress:Plugin|odd|":            {"CVE-2099-0004"},
			"WordPress:Theme|twentytwenty|":    {"CVE-2099-0030"},
			"WordPress:Theme|astra|":           {"CVE-2099-0031"},
		},
		map[string]map[string]any{
			"CVE-2099-0001": osvRecord("CVE-2099-0001", "WordPress:Core", "wordpress", "HIGH", "5.4.2"),
			// core filed under the older ecosystem name: the same package
			"CVE-2099-0002": osvRecord("CVE-2099-0002", "WordPress", "wordpress", "", "6.0"),
			"CVE-2099-0010": osvRecord("CVE-2099-0010", "WordPress:Plugin", "contact-form-7", "CRITICAL", "5.3.2"),
			"CVE-2099-0011": lastAffected("CVE-2099-0011", "WordPress:Plugin", "contact-form-7", "5.9.5"),
			"CVE-2099-0020": osvRecord("CVE-2099-0020", "WordPress:Plugin", "wpforms-lite", "", "1.8.1.3"),
			"CVE-2099-0003": git,
			"CVE-2099-0004": osvRecord("CVE-2099-0004", "WordPress:Plugin", "odd", "", "2.0-beta"),
			// a plugin's record under a theme's slug: never applied to the theme
			"CVE-2099-0030": osvRecord("CVE-2099-0030", "WordPress:Plugin", "twentytwenty", "HIGH", "9.0"),
			"CVE-2099-0031": osvRecord("CVE-2099-0031", "WordPress:Theme", "astra", "", "4.1.6"),
		})}
}

func readme(name, tag string) http.HandlerFunc {
	return answer(200, "text/plain", "=== "+name+" ===\nContributors: lab\nStable tag: "+tag+"\nLicense: GPLv2\n\n== Changelog ==\n")
}

func styleCSS(name, ver string) http.HandlerFunc {
	return answer(200, "text/css", "/*\nTheme Name: "+name+"\nAuthor: lab\nVersion: "+ver+"\n*/\nbody{margin:0}")
}

func TestCMSExposureComponents(t *testing.T) {
	home := func(gen string, assets ...string) string {
		var b strings.Builder
		b.WriteString(`<!doctype html><html><head>`)
		if gen != "" {
			b.WriteString(`<meta name="generator" content="WordPress ` + gen + `" />`)
		}
		for _, a := range assets {
			b.WriteString(`<script src='` + a + `'></script>`)
		}
		b.WriteString(`<link rel='stylesheet' href='/wp-includes/a.css'></head></html>`)
		return b.String()
	}
	cf7 := "/wp-content/plugins/contact-form-7/includes/js/index.js?ver="
	closed := map[string]http.HandlerFunc{"/xmlrpc.php": answer(403, "text/html", "no")}
	with := func(extra map[string]http.HandlerFunc) map[string]http.HandlerFunc {
		out := map[string]http.HandlerFunc{}
		for k, v := range closed {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	cases := []struct {
		name, home string
		routes     map[string]http.HandlerFunc
		keys       []string
		requests   int
	}{
		{"vulnerable core, plugin and theme", home("5.4.1", cf7+"5.3.1", "/wp-content/plugins/contact-form-7/a.css?ver=5.3.1", "/wp-content/themes/astra/style.css?ver=4.1.5"),
			with(map[string]http.HandlerFunc{"/wp-content/plugins/contact-form-7/readme.txt": readme("Contact Form 7", "5.3.1"), "/wp-content/themes/astra/style.css": styleCSS("Astra", "4.1.5")}),
			[]string{"cms_version_disclosed", "wp_core_vulnerable", "wp_plugin_vulnerable", "wp_theme_vulnerable"}, 6},
		{"last_affected includes its own version", home("", cf7+"5.9.5"),
			with(map[string]http.HandlerFunc{"/wp-content/plugins/contact-form-7/readme.txt": readme("Contact Form 7", "5.9.5")}), []string{"wp_plugin_vulnerable"}, 5},
		{"four-part versions", home("", "/wp-content/plugins/wpforms-lite/a.js?ver=1.8.1.2"),
			with(map[string]http.HandlerFunc{"/wp-content/plugins/wpforms-lite/readme.txt": readme("WPForms", "1.8.1.2")}), []string{"wp_plugin_vulnerable"}, 5},
		{"fixed versions", home("6.0", cf7+"5.9.6", "/wp-content/plugins/wpforms-lite/a.js?ver=1.8.1.3", "/wp-content/themes/astra/x.css?ver=1"),
			with(map[string]http.HandlerFunc{"/wp-content/plugins/contact-form-7/readme.txt": readme("Contact Form 7", "5.9.6"), "/wp-content/plugins/wpforms-lite/readme.txt": readme("WPForms", "1.8.1.3"), "/wp-content/themes/astra/style.css": styleCSS("Astra", "4.1.6")}),
			[]string{"cms_version_disclosed"}, 7},
		{"readme and ?ver= disagree", home("", cf7+"5.9.6"),
			with(map[string]http.HandlerFunc{"/wp-content/plugins/contact-form-7/readme.txt": readme("Contact Form 7", "5.3.1")}), nil, 5},
		{"no ?ver=: the readme is never read", home("", "/wp-content/plugins/contact-form-7/a.js"), closed, nil, 4},
		{"Stable tag: trunk", home("", cf7+"5.3.1"),
			with(map[string]http.HandlerFunc{"/wp-content/plugins/contact-form-7/readme.txt": readme("Contact Form 7", "trunk")}), nil, 5},
		{"a page at the readme address", home("", cf7+"5.3.1"),
			with(map[string]http.HandlerFunc{"/wp-content/plugins/contact-form-7/readme.txt": answer(200, "text/html", "<html>=== x ===\nStable tag: 5.3.1</html>")}), nil, 5},
		{"another site's plugin files", home("", "https://cdn.example.test/wp-content/plugins/contact-form-7/a.js?ver=5.3.1"), closed, nil, 4},
		{"only GIT ranges", home("", "/wp-content/plugins/gitonly/a.js?ver=1.0"),
			with(map[string]http.HandlerFunc{"/wp-content/plugins/gitonly/readme.txt": readme("Git only", "1.0")}), nil, 5},
		{"an event that does not parse", home("", "/wp-content/plugins/odd/a.js?ver=1.0"),
			with(map[string]http.HandlerFunc{"/wp-content/plugins/odd/readme.txt": readme("Odd", "1.0")}), nil, 5},
		{"a plugin's record under the theme's slug", home("", "/wp-content/themes/twentytwenty/style.css?ver=1.2"),
			with(map[string]http.HandlerFunc{"/wp-content/themes/twentytwenty/style.css": styleCSS("Twenty Twenty", "1.2")}), nil, 5},
		{"a style.css without a theme header", home("", "/wp-content/themes/astra/style.css?ver=4.1.5"),
			with(map[string]http.HandlerFunc{"/wp-content/themes/astra/style.css": answer(200, "text/css", "body{} /* Version: 4.1.5 */")}), nil, 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url, asked := cmsSite(t, tc.home, nil, tc.routes)
			fs := run(t, cmsCheck(t), url)
			requireKeys(t, fs, tc.keys...)
			if len(*asked) != tc.requests {
				t.Errorf("requests = %v, want %d", *asked, tc.requests)
			}
			for _, f := range fs {
				switch f.FindingKey {
				case "wp_plugin_vulnerable":
					if f.Params["version"] == "5.3.1" && (f.Params["advisories"] != "CVE-2099-0010, CVE-2099-0011" || f.Params["fixed_version"] != "5.3.2" || f.Params["count"] != "2") {
						t.Errorf("params %v", f.Params)
					}
					if !strings.HasSuffix(f.Evidence.Location, "/readme.txt") {
						t.Errorf("location %s", f.Evidence.Location)
					}
				case "wp_core_vulnerable":
					if f.Params["version"] != "5.4.1" || f.Params["advisories"] != "CVE-2099-0001, CVE-2099-0002" || f.Params["fixed_version"] != "6.0" {
						t.Errorf("params %v", f.Params)
					}
				case "wp_theme_vulnerable":
					if f.Params["theme"] != "astra" || f.Params["fixed_version"] != "4.1.6" {
						t.Errorf("params %v", f.Params)
					}
				}
			}
		})
	}
}
