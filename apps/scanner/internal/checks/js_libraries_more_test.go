package checks

import (
	"net/http"
	"net/url"
	"testing"
)

// The banners as the npm dist files at the lab's versions start (test_corpus/jslab).
var moreBanners = map[string][2]string{
	"(function(){\n//     Underscore.js 1.12.0\n//     https://underscorejs.org\n//     (c) 2009-2020 Jeremy Ashkenas":    {"underscore", "1.12.0"},
	"/*! jQuery Validation Plugin - v1.19.2 - 5/23/2020\n * https://jqueryvalidation.org/":                                {"jquery-validation", "1.19.2"},
	"/* axios v0.21.0 | (c) 2020 by Matt Zabriskie */\n!function(e,t){}":                                                  {"axios", "0.21.0"},
	"/*! Axios v1.23.0 Copyright (c) 2026 Matt Zabriskie and contributors */":                                             {"axios", "1.23.0"},
	"/*!\n * Chart.js v2.9.3\n * https://www.chartjs.org\n * (c) 2019 Chart.js Contributors":                              {"chart.js", "2.9.3"},
	"/*! Select2 4.0.5 | https://github.com/select2/select2/blob/master/LICENSE.md */!function(a){}":                      {"select2", "4.0.5"},
	"/*! markdown-it 12.3.0 https://github.com/markdown-it/markdown-it @license MIT */":                                   {"markdown-it", "12.3.0"},
	"/*!\n * UAParser.js v0.7.21\n * Lightweight JavaScript-based User-Agent string parser":                               {"ua-parser-js", "0.7.21"},
	"/*!\n\nJSZip v3.1.5 - A JavaScript class for generating and reading zip files\n<http://stuartk.com/jszip>":           {"jszip", "3.1.5"},
	"/*!\n DataTables 1.10.20\n \xa92008-2019 SpryMedia Ltd - datatables.net/license\n*/":                                 {"datatables.net", "1.10.20"}, // Latin-1 ©, as shipped
	"/*!\n DataTables 1.10.20\n ©2008-2019 SpryMedia Ltd - datatables.net/license\n*/":                                    {"datatables.net", "1.10.20"},
	"/**\n * @license\n * Video.js 7.13.3 <http://videojs.com/>\n * Copyright Brightcove, Inc.":                           {"video.js", "7.13.3"},
	"/*!\n * Quill Editor v1.3.7\n * https://quilljs.com/\n * Copyright (c) 2014, Jason Chen":                             {"quill", "1.3.7"},
	"/**\n * Swiper 6.4.0\n * Most modern mobile touch slider and framework":                                              {"swiper", "6.4.0"},
	"/** @license React v16.4.0\n * react-dom.production.min.js\n *\n * Copyright (c) 2013-present, Facebook, Inc.":       {"react-dom", "16.4.0"},
	"/*!\n * Bootstrap-select v1.13.5 (https://developer.snapappointments.com/bootstrap-select)\n *":                      {"bootstrap-select", "1.13.5"},
	"/*\n Highcharts JS v7.1.0 (2019-04-01)\n\n (c) 2009-2018 Torstein Honsi\n\n License: www.highcharts.com/license\n*/": {"highcharts", "7.1.0"},
}

// Each banner is read as its own library and nothing else.
func TestMoreJSLibraryBanners(t *testing.T) {
	for body, want := range moreBanners {
		var got [][2]string
		for _, l := range jsLibraries {
			if m := l.banner.FindStringSubmatch(body); m != nil {
				got = append(got, [2]string{l.npm, m[1]})
			}
		}
		if len(got) != 1 || got[0] != want {
			t.Errorf("%q: got %v, want %v", body, got, want)
		}
	}
}

// Mentions, credits and look-alikes are not banners. retire.js (the lab's oracle)
// reads a bare "Quill Editor v1.3.7" as Quill; GuardHub also wants the next banner line.
func TestMoreJSLibraryMentionsAreNotBanners(t *testing.T) {
	for _, body := range []string{
		"/* Tested with Chart.js v2.9.3, Select2 4.0.5, axios v0.21.0 and UAParser.js v0.7.21. */",
		"/* Quill Editor v1.3.7 */",
		"// Underscore.js 1.12.0 is loaded by the host page",
		"/** @license Lodash lodash.com/license | Underscore.js 1.8.3 underscorejs.org/LICENSE */",
		"/* see the Highcharts JS v7.1.0 (2019-04-01) docs */",
		"/* React v16.4.0 (react-dom) is pinned in package.json */",
		"/** @license React v16.4.0\n * react.production.min.js */", // react, not react-dom
		"/* Bootstrap-select v1.13.5 needs Bootstrap 3 */",
		"/* jQuery Validation Plugin v1.19.2 checks the forms */",
		"/* JSZip v3.1.5 and DataTables 1.10.20 */",
		"/* markdown-it 12.3.0 renders the help pages */",
		"/* Swiper 6.4.0 */",
		"/*! Select2 4.0.5 */",
		"/* axios v0.21.0 | (c) 2020 by Someone Else */",
	} {
		for _, l := range jsLibraries {
			if m := l.banner.FindStringSubmatch(body); m != nil {
				t.Errorf("%q read as %s %s", body, l.npm, m[1])
			}
		}
	}
}

func TestMoreJSLibrariesFromCDN(t *testing.T) {
	cases := map[string][2]string{
		"https://cdnjs.cloudflare.com/ajax/libs/underscore.js/1.12.0/underscore-min.js":             {"underscore", "1.12.0"},
		"https://cdnjs.cloudflare.com/ajax/libs/Chart.js/2.9.3/Chart.min.js":                        {"chart.js", "2.9.3"},
		"https://cdnjs.cloudflare.com/ajax/libs/UAParser.js/0.7.21/ua-parser.min.js":                {"ua-parser-js", "0.7.21"},
		"https://cdnjs.cloudflare.com/ajax/libs/Swiper/6.4.0/swiper-bundle.min.js":                  {"swiper", "6.4.0"},
		"https://cdnjs.cloudflare.com/ajax/libs/jquery-validate/1.19.2/jquery.validate.min.js":      {"jquery-validation", "1.19.2"},
		"https://cdnjs.cloudflare.com/ajax/libs/datatables/1.10.20/js/jquery.dataTables.min.js":     {"datatables.net", "1.10.20"},
		"https://cdnjs.cloudflare.com/ajax/libs/react-dom/16.4.0/umd/react-dom.production.min.js":   {"react-dom", "16.4.0"},
		"https://cdn.jsdelivr.net/npm/axios@0.21.0/dist/axios.min.js":                               {"axios", "0.21.0"},
		"https://cdn.jsdelivr.net/npm/highcharts@7.1.0/highcharts.js":                               {"highcharts", "7.1.0"},
		"https://unpkg.com/select2@4.0.5/dist/js/select2.min.js":                                    {"select2", "4.0.5"},
		"https://unpkg.com/video.js@7.13.3/dist/video.min.js":                                       {"video.js", "7.13.3"},
		"https://cdn.jsdelivr.net/npm/datatables.net@1.10.20/js/jquery.dataTables.min.js":           {"datatables.net", "1.10.20"},
		"https://cdnjs.cloudflare.com/ajax/libs/bootstrap-select/1.13.5/js/bootstrap-select.min.js": {"bootstrap-select", "1.13.5"},
	}
	for raw, want := range cases {
		u, _ := url.Parse(raw)
		lib, ver, ok := fromCDN(u)
		if !ok || lib != want[0] || ver != want[1] {
			t.Errorf("%s: got %s %s %v, want %v", raw, lib, ver, ok, want)
		}
	}
	for _, raw := range []string{
		"https://cdnjs.cloudflare.com/ajax/libs/chart.js/2.9.3/Chart.min.js", // cdnjs names are exact: not "Chart.js"
		"https://cdn.jsdelivr.net/npm/axios@0/dist/axios.min.js",             // a range
		"https://unpkg.com/select2/dist/js/select2.min.js",                   // no version
	} {
		u, _ := url.Parse(raw)
		if lib, ver, ok := fromCDN(u); ok {
			t.Errorf("%s: read as %s %s", raw, lib, ver)
		}
	}
}

// A vendor bundle that keeps the license banners: one finding per library, each at
// "<bundle>#<library>" so each has its own fingerprint; the current library in it
// (no advisory) is not reported.
func TestMoreJSLibrariesVendorBundle(t *testing.T) {
	bundle := "!function(){}();\n(function(){\n//     Underscore.js 1.12.0\n//     https://underscorejs.org\n})();\n" +
		"/*!\n * Bootstrap-select v1.13.5 (https://developer.snapappointments.com/bootstrap-select)\n */\n" +
		"/*!\n\nJSZip v3.10.2 - A JavaScript class for generating and reading zip files\n*/\n"
	srv := site(t, false, map[string]http.HandlerFunc{
		"/":                 html(`<!doctype html><title>Shop</title><script src="/static/vendor.js"></script>`),
		"/static/vendor.js": js(bundle),
	})
	c := JSLibraries{OSV: fakeOSV(t,
		map[string][]string{
			"npm|underscore|1.12.0":       {"GHSA-cf4h-3jhx-xvhq"},
			"npm|bootstrap-select|1.13.5": {"GHSA-7c82-mp33-r854"},
			"npm|jszip|3.10.2":            {},
		},
		map[string]map[string]any{
			"GHSA-cf4h-3jhx-xvhq": osvRecord("GHSA-cf4h-3jhx-xvhq", "npm", "underscore", "HIGH", "1.12.1", "CVE-2021-23358"),
			"GHSA-7c82-mp33-r854": osvRecord("GHSA-7c82-mp33-r854", "npm", "bootstrap-select", "MODERATE", "1.13.6", "CVE-2019-20921"),
		})}
	fs := run(t, c, srv.URL)
	requireKeys(t, fs, "vulnerable_js_library", "vulnerable_js_library")
	for _, f := range fs {
		if f.Evidence.Location != srv.URL+"/static/vendor.js#"+f.Params["library"] || f.Params["script"] != srv.URL+"/static/vendor.js" {
			t.Errorf("%s at %s", f.Params["library"], f.Evidence.Location)
		}
	}
	if fs[0].Params["library"] != "bootstrap-select" || fs[1].Params["library"] != "underscore" || fs[1].Params["fixed_version"] != "1.12.1" {
		t.Fatalf("got %v / %v", fs[0].Params, fs[1].Params)
	}
}
