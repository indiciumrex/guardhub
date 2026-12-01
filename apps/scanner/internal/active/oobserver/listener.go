package oobserver

// Listener is the production out-of-band collaborator (cmd/oobd, ADR-0008 §6).
//
// Probe side (plain HTTP behind the host's reverse proxy): http://<Domain>/<id>[/...] (path-based,
// needs only one A record) or http://<id>.<Domain>/ (needs wildcard DNS). Every request is
// answered with an empty 204 — never content, never a redirect, nothing from the request is
// reflected — and recorded as an interaction for <id> (source IP, time, method, path). Bodies
// and headers are never read or kept.
//
// Query side (HTTPS via the reverse proxy, a separate port): GET /v1/interactions/<id> with
// "Authorization: Bearer <shared secret>" answers {"id", "hits", "first_seen"}. Without the
// secret nothing is disclosed. The secret lives only on the two servers (a file), never in the
// repository.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

// LabelRe is a valid interaction id: one DNS label, lowercase.
var LabelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{6,62}$`)

const maxPathLog = 200

type record struct {
	first time.Time
	hits  int
}

// Listener records interactions per id (at most Max ids, each kept for TTL).
type Listener struct {
	Domain         string         // e.g. "oob.sunizeka.net" (lowercase, no dots around)
	Secret         []byte         // the query bearer secret
	TrustedProxies []netip.Prefix // peers whose X-Real-IP is believed (the reverse proxy)
	Log            io.Writer      // one JSON line per interaction (nil: not logged)
	TTL            time.Duration  // default 24h
	Max            int            // default 100000
	Now            func() time.Time

	mu    sync.Mutex
	recs  map[string]*record
	order []string // insertion order, for expiry and the cap
	logMu sync.Mutex
}

func (l *Listener) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *Listener) ttl() time.Duration {
	if l.TTL > 0 {
		return l.TTL
	}
	return 24 * time.Hour
}

func (l *Listener) max() int {
	if l.Max > 0 {
		return l.Max
	}
	return 100000
}

// ID returns the interaction id for a Host header, or "" when host is not <id>.<Domain>.
func (l *Listener) ID(host string) string {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	suffix := "." + strings.ToLower(l.Domain)
	if l.Domain == "" || !strings.HasSuffix(h, suffix) {
		return ""
	}
	id := strings.TrimSuffix(h, suffix)
	if !LabelRe.MatchString(id) {
		return ""
	}
	return id
}

func (l *Listener) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	for _, p := range l.TrustedProxies {
		if p.Contains(peer.Unmap()) {
			if real, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); err == nil {
				return real.Unmap().String()
			}
			break
		}
	}
	return peer.Unmap().String()
}

func (l *Listener) record(id string, at time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.recs == nil {
		l.recs = map[string]*record{}
	}
	// expire the oldest ids first (insertion order == first-seen order); an expired id that is
	// hit again starts over
	cut := at.Add(-l.ttl())
	for len(l.order) > 0 && l.recs[l.order[0]].first.Before(cut) {
		delete(l.recs, l.order[0])
		l.order = l.order[1:]
	}
	if rec, ok := l.recs[id]; ok {
		rec.hits++
		return
	}
	for len(l.order) >= l.max() { // the cap: the oldest id goes
		delete(l.recs, l.order[0])
		l.order = l.order[1:]
	}
	l.recs[id] = &record{first: at, hits: 1}
	l.order = append(l.order, id)
}

// Lookup returns the hit count and first-seen time for id (0 when unknown or expired).
func (l *Listener) Lookup(id string) (int, time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.recs[id]
	if !ok || rec.first.Before(l.now().Add(-l.ttl())) {
		return 0, time.Time{}
	}
	return rec.hits, rec.first
}

// PathID returns the interaction id for a request to http://<Domain>/<id>[/...]: the first path
// segment, when the Host is exactly <Domain>; "" otherwise.
func (l *Listener) PathID(host, path string) string {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = strings.TrimSuffix(hh, ".")
	}
	if l.Domain == "" || h != strings.ToLower(l.Domain) {
		return ""
	}
	seg, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	seg = strings.ToLower(seg)
	if !LabelRe.MatchString(seg) {
		return ""
	}
	return seg
}

// Probe is the inert side: an empty 204 for every request, recorded when the request names an id
// (http://<Domain>/<id> or http://<id>.<Domain>/).
func (l *Listener) Probe() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := l.ID(r.Host)
		if id == "" {
			id = l.PathID(r.Host, r.URL.Path)
		}
		if id != "" {
			at := l.now().UTC()
			l.record(id, at)
			l.logLine(id, at, r)
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func (l *Listener) logLine(id string, at time.Time, r *http.Request) {
	if l.Log == nil {
		return
	}
	path := r.URL.EscapedPath()
	if len(path) > maxPathLog {
		path = path[:maxPathLog]
	}
	method := r.Method
	if len(method) > 16 {
		method = method[:16]
	}
	line, _ := json.Marshal(map[string]string{
		"t": at.Format(time.RFC3339Nano), "id": id, "ip": l.clientIP(r), "method": method, "path": path,
	})
	l.logMu.Lock()
	defer l.logMu.Unlock()
	_, _ = l.Log.Write(append(line, '\n'))
}

func (l *Listener) authorized(r *http.Request) bool {
	if len(l.Secret) == 0 {
		return false
	}
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return false
	}
	a, b := sha256.Sum256([]byte(got)), sha256.Sum256(l.Secret)
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// API is the query side: GET /v1/interactions/<id> with the bearer secret.
func (l *Listener) API() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/health" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		id, ok := strings.CutPrefix(r.URL.Path, "/v1/interactions/")
		if !ok {
			http.NotFound(w, r)
			return
		}
		if !l.authorized(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !LabelRe.MatchString(id) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		hits, first := l.Lookup(id)
		out := map[string]any{"id": id, "hits": hits, "first_seen": ""}
		if hits > 0 {
			out["first_seen"] = first.UTC().Format(time.RFC3339)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(out)
	})
}
