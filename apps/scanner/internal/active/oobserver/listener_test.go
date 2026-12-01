package oobserver

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const testSecret = "0123456789abcdef0123456789abcdef"

func newListener(buf io.Writer) *Listener {
	return &Listener{Domain: "oob.example.net", Secret: []byte(testSecret), Log: buf,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
}

func probe(t *testing.T, l *Listener, method, host, target, remote string, hdr map[string]string, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host = host
	r.RemoteAddr = remote
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	l.Probe().ServeHTTP(w, r)
	return w
}

func query(t *testing.T, l *Listener, id, auth string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/v1/interactions/"+id, nil)
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	l.API().ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func TestProbeIsInertForEveryRequest(t *testing.T) {
	var logs bytes.Buffer
	l := newListener(&logs)
	cases := []struct{ method, host, target, body string }{
		{http.MethodGet, "abc1234-xyz.oob.example.net", "/", ""},
		{http.MethodPost, "abc1234-xyz.oob.example.net", "/x?redirect=https://evil.example/&q=<script>", "payload=<b>"},
		{http.MethodGet, "ABC1234-XYZ.OOB.EXAMPLE.NET:80", "/../../etc/passwd", ""},
		{http.MethodGet, "other.example.org", "/", ""}, // not ours: still an empty 204, not recorded
		{http.MethodGet, "a.b.oob.example.net", "/", ""},
	}
	for _, c := range cases {
		w := probe(t, l, c.method, c.host, c.target, "203.0.113.7:4444", nil, c.body)
		if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
			t.Fatalf("%s %s%s: %d %q", c.method, c.host, c.target, w.Code, w.Body.String())
		}
		if loc := w.Header().Get("Location"); loc != "" {
			t.Fatalf("redirect %q", loc)
		}
		if ct := w.Header().Get("Content-Type"); ct != "" {
			t.Fatalf("content type %q", ct)
		}
	}
	if n, _ := l.Lookup("abc1234-xyz"); n != 3 {
		t.Fatalf("hits = %d, want 3", n)
	}
	if strings.Contains(logs.String(), "payload=") || strings.Contains(logs.String(), "evil.example") { // no body, no query string
		t.Fatalf("body or headers logged: %s", logs.String())
	}
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("log lines %d: %s", len(lines), logs.String())
	}
	var first map[string]string
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first["id"] != "abc1234-xyz" || first["ip"] != "203.0.113.7" || first["method"] != "GET" || first["path"] != "/" || first["t"] == "" {
		t.Fatalf("log %v", first)
	}
}

func TestClientIPTrustsOnlyTheProxy(t *testing.T) {
	var logs bytes.Buffer
	l := newListener(&logs)
	probe(t, l, http.MethodGet, "abc1234-p1.oob.example.net", "/", "10.1.2.3:5555", map[string]string{"X-Real-IP": "198.51.100.9"}, "")
	probe(t, l, http.MethodGet, "abc1234-p2.oob.example.net", "/", "203.0.113.7:5555", map[string]string{"X-Real-IP": "198.51.100.9"}, "")
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if !strings.Contains(lines[0], `"ip":"198.51.100.9"`) || !strings.Contains(lines[1], `"ip":"203.0.113.7"`) {
		t.Fatalf("ips: %v", lines)
	}
}

func TestQueryNeedsTheSecret(t *testing.T) {
	l := newListener(io.Discard)
	probe(t, l, http.MethodGet, "abc1234-q.oob.example.net", "/", "203.0.113.7:1", nil, "")
	for _, auth := range []string{"", "Bearer wrong", testSecret, "Basic " + testSecret, "Bearer " + testSecret + "x"} {
		if w, _ := query(t, l, "abc1234-q", auth); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "hits") {
			t.Fatalf("auth %q: %d %s", auth, w.Code, w.Body.String())
		}
	}
	w, out := query(t, l, "abc1234-q", "Bearer "+testSecret)
	if w.Code != http.StatusOK || out["hits"].(float64) != 1 || out["id"] != "abc1234-q" || out["first_seen"] == "" {
		t.Fatalf("%d %v", w.Code, out)
	}
	if _, out := query(t, l, "abc1234-none", "Bearer "+testSecret); out["hits"].(float64) != 0 || out["first_seen"] != "" {
		t.Fatalf("unknown id %v", out)
	}
	if w, _ := query(t, l, "BAD..ID", "Bearer "+testSecret); w.Code != http.StatusBadRequest {
		t.Fatalf("bad id %d", w.Code)
	}
	empty := &Listener{Domain: "oob.example.net"} // no secret configured: nothing is ever disclosed
	r := httptest.NewRequest(http.MethodGet, "/v1/interactions/abc1234-q", nil)
	r.Header.Set("Authorization", "Bearer ")
	w2 := httptest.NewRecorder()
	empty.API().ServeHTTP(w2, r)
	if w2.Code != http.StatusUnauthorized {
		t.Fatalf("no secret: %d", w2.Code)
	}
}

func TestInteractionsExpireAndAreCapped(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	l := &Listener{Domain: "oob.example.net", TTL: time.Hour, Max: 2, Now: func() time.Time { return now }, Log: io.Discard}
	hit := func(id string) { probe(t, l, http.MethodGet, id+".oob.example.net", "/", "203.0.113.7:1", nil, "") }
	hit("abc1234-a")
	hit("abc1234-b")
	hit("abc1234-c") // over the cap: the oldest goes
	if n, _ := l.Lookup("abc1234-a"); n != 0 {
		t.Fatal("cap not applied")
	}
	if n, _ := l.Lookup("abc1234-c"); n != 1 {
		t.Fatal("newest lost")
	}
	now = now.Add(2 * time.Hour)
	if n, _ := l.Lookup("abc1234-c"); n != 0 {
		t.Fatal("expired id still reported")
	}
	hit("abc1234-d")
	if len(l.order) != 1 || len(l.recs) != 1 {
		t.Fatalf("expired ids kept: %v", l.order)
	}
}

func TestPathBasedProbeIDs(t *testing.T) {
	var logs bytes.Buffer
	l := newListener(&logs)
	cases := []struct{ host, target, want string }{
		{"oob.example.net", "/abc1234-xyz", "abc1234-xyz"},
		{"OOB.EXAMPLE.NET:80", "/ABC1234-XYZ/more?x=1", "abc1234-xyz"},
		{"oob.example.net.", "/abc1234-xyz/", "abc1234-xyz"},
		{"oob.example.net", "/", ""},                        // no id
		{"oob.example.net", "/v1/interactions/abc1234", ""}, // "v1" is not an id
		{"oob.example.net", "/short", ""},                   // too short for an id
		{"oob.example.net", "/../etc/passwd", ""},
		{"other.example.org", "/abc1234-xyz", ""}, // not our host: not recorded
		{"x.oob.example.net.evil.org", "/abc1234-xyz", ""},
	}
	for _, c := range cases {
		if got := l.PathID(c.host, strings.SplitN(c.target, "?", 2)[0]); got != c.want {
			t.Errorf("PathID(%q, %q) = %q, want %q", c.host, c.target, got, c.want)
		}
		w := probe(t, l, http.MethodGet, c.host, c.target, "203.0.113.7:4444", nil, "")
		if w.Code != http.StatusNoContent || w.Body.Len() != 0 || w.Header().Get("Location") != "" {
			t.Fatalf("%s%s: %d %q", c.host, c.target, w.Code, w.Body.String())
		}
	}
	if hits, _ := l.Lookup("abc1234-xyz"); hits != 3 {
		t.Fatalf("path id hits = %d, want 3", hits)
	}
	if n := strings.Count(logs.String(), "\n"); n != 3 {
		t.Fatalf("logged %d lines, want 3: %s", n, logs.String())
	}
	if !strings.Contains(logs.String(), `"path":"/ABC1234-XYZ/more"`) {
		t.Fatalf("the path is not logged: %s", logs.String())
	}
	w, out := query(t, l, "abc1234-xyz", "Bearer "+testSecret)
	if w.Code != http.StatusOK || out["hits"] != float64(3) {
		t.Fatalf("query: %d %v", w.Code, out)
	}
}
