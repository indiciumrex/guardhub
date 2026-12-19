package checks

import (
	"net/http"
	"net/url"
	"reflect"
	"testing"

	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

func TestFormProblems(t *testing.T) {
	const pw = `<input type="password" name="p">`
	sent, inURL, plain := "password_sent_unencrypted", "password_in_url", "form_action_insecure"
	cases := []struct {
		name, page, body string
		headers          []string
		want             []string
	}{
		{"http page, posts to itself", "http://a.test/login", `<form method="post">` + pw, nil, []string{sent}},
		{"https page, posts to itself", "https://a.test/login", `<form method="post">` + pw, nil, nil},
		{"https page, explicit http action", "https://a.test/", `<form method="POST" action="http://b.test/in">` + pw, nil, []string{sent}},
		{"http page, https action", "http://a.test/", `<form method="post" action="https://a.test/in">` + pw, nil, nil},
		{"newsletter form to http", "https://a.test/", `<form method="post" action="http://b.test/news"><input name="mail">`, nil, []string{plain}},
		{"the same on an http page is tls_cert's", "http://a.test/", `<form method="post" action="/news"><input name="mail">`, nil, nil},
		{"base href decides", "https://a.test/", `<base href="http://b.test/"><form method="post" action="news"><input name="mail">`, nil, []string{plain}},
		{"base href does not touch a form without action", "https://a.test/", `<base href="http://b.test/"><form method="post">` + pw, nil, nil},
		{"explicit get", "https://a.test/", `<script src="/a.js"></script><form method="get" action="/in">` + pw, nil, []string{inURL}},
		{"default get, no scripts", "https://a.test/", `<form action="/in">` + pw, nil, []string{inURL}},
		{"default get, a script takes over", "https://a.test/", `<form>` + pw + `</form><script src="/app.js"></script>`, nil, nil},
		{"default get, onsubmit", "https://a.test/", `<form onsubmit="return send()">` + pw, nil, nil},
		{"both problems", "http://a.test/", `<form method="get">` + pw, nil, []string{sent, inURL}},
		{"localhost", "https://a.test/", `<form method="post" action="http://localhost:3000/in">` + pw, nil, nil},
		{"javascript action", "http://a.test/", `<form method="post" action="javascript:void(0)">` + pw, nil, nil},
		{"field without a name is not sent", "http://a.test/", `<form method="post"><input type="password">`, nil, nil},
		{"disabled field is not sent", "http://a.test/", `<form method="post"><input type="password" name="p" disabled>`, nil, nil},
		{"template", "http://a.test/", `<template><form method="post">` + pw + `</form></template>`, nil, nil},
		{"comment and text", "http://a.test/", `<!-- <form method="post">` + pw + ` --><pre>&lt;form&gt;` + `</pre>`, nil, nil},
		{"upgraded by CSP", "https://a.test/", `<form method="post" action="http://b.test/in">` + pw, []string{"Content-Security-Policy", "upgrade-insecure-requests"}, nil},
		{"upgraded by a meta CSP", "https://a.test/", `<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests"><form method="post" action="http://b.test/in">` + pw, nil, nil},
		{"refused by form-action", "https://a.test/", `<form method="post" action="http://b.test/in">` + pw, []string{"Content-Security-Policy", "form-action 'self'"}, nil},
		{"allowed by form-action", "https://a.test/", `<form method="post" action="http://b.test/in">` + pw, []string{"Content-Security-Policy", "form-action 'self' http://b.test"}, []string{sent}},
		{"report-only refuses nothing", "https://a.test/", `<form method="post" action="http://b.test/in">` + pw, []string{"Content-Security-Policy-Report-Only", "form-action 'self'"}, []string{sent}},
		{"HSTS of the same host", "https://a.test/", `<form method="post" action="http://a.test/in">` + pw, []string{"Strict-Transport-Security", "max-age=31536000"}, nil},
		{"HSTS says nothing about another host", "https://a.test/", `<form method="post" action="http://b.test/in">` + pw, []string{"Strict-Transport-Security", "max-age=31536000"}, []string{sent}},
		{"HSTS switched off", "https://a.test/", `<form method="post" action="http://a.test/in">` + pw, []string{"Strict-Transport-Security", "max-age=0"}, []string{sent}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse(tc.page)
			if err != nil {
				t.Fatal(err)
			}
			h := http.Header{"Content-Type": {"text/html"}}
			for i := 0; i+1 < len(tc.headers); i += 2 {
				h.Set(tc.headers[i], tc.headers[i+1])
			}
			page := &probe.Response{StatusCode: 200, URL: u, Header: h, Body: []byte("<!doctype html><body>" + tc.body)}
			forms, scripts := pageForms(page.URL, page.Body)
			var got []string
			for _, f := range forms {
				got = append(got, f.problems(page, scripts)...)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// The check only reads: the login page is requested once, and nothing is submitted.
func TestFormSecurityReadsOnly(t *testing.T) {
	form := `<!doctype html><form action="http://b.example/in" method="get"><input type="password" name="p"></form>`
	var methods []string
	srv := site(t, false, map[string]http.HandlerFunc{
		"/": text("plain"),
	})
	requireKeys(t, run(t, FormSecurity{}, srv.URL)) // not a page
	srv = site(t, false, map[string]http.HandlerFunc{
		"/": func(w http.ResponseWriter, r *http.Request) {
			methods = append(methods, r.Method+" "+r.URL.Path)
			html(`<!doctype html><a href="/account/login">Sign in</a>`)(w, r)
		},
		"/account/login": func(w http.ResponseWriter, r *http.Request) {
			methods = append(methods, r.Method+" "+r.URL.Path)
			html(form)(w, r)
		},
	})
	fs := run(t, FormSecurity{}, srv.URL)
	requireKeys(t, fs, "password_in_url", "password_sent_unencrypted")
	if fs[0].Params["action"] != "http://b.example/in" {
		t.Errorf("params = %v", fs[0].Params)
	}
	if !reflect.DeepEqual(methods, []string{"GET /", "GET /account/login"}) {
		t.Errorf("requests = %v", methods)
	}
}
