package checks

// exposed_services: data stores and the Docker API that answer anyone on the
// site's own host. One connection per port, one fixed read-only message each
// (probe/service.go). A finding needs the product's own answer to a question it
// only answers when no login is required; a login prompt, a refusal, another
// protocol, a closed port or silence is never a finding.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// ExposedServices implements the exposed_services check.
type ExposedServices struct{}

// ID implements Check.
func (ExposedServices) ID() string { return evidence.CheckExposedServices }

type exposedService struct {
	service probe.Service
	key     string
	// open judges the answer: the product's name and what proves it needs no login.
	open func(answer []byte) (product, proof string, ok bool)
}

var exposedServices = []exposedService{
	{probe.ServiceDocker, "docker_api_open", dockerOpen},
	{probe.ServiceRedis, "redis_open", redisOpen},
	{probe.ServiceMongoDB, "mongodb_open", mongoOpen},
	{probe.ServiceElasticsearch, "elasticsearch_open", elasticsearchOpen},
	{probe.ServiceMemcached, "memcached_open", memcachedOpen},
	{probe.ServiceCouchDB, "couchdb_open", couchdbOpen},
	{probe.ServiceRegistry, "docker_registry_open", registryOpen},
	{probe.ServiceCassandra, "cassandra_open", cassandraOpen},
}

// Run implements Check.
func (c ExposedServices) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	var out []evidence.Finding
	for _, s := range exposedServices {
		port := t.Probe.ServicePort(s.service)
		if port == t.Origin.Port() {
			continue // the site itself runs there: open_admin judges it
		}
		answer, err := t.Probe.ServiceHello(ctx, t.Host(), s.service)
		if errors.Is(err, probe.ErrNoServiceAnswer) {
			continue
		}
		if errors.Is(err, probe.ErrUnresolvableTarget) {
			return out, fmt.Errorf("%w: %w", ErrTargetUnreachable, err)
		}
		if err != nil {
			return out, err
		}
		if product, proof, ok := s.open(answer); ok {
			out = append(out, evidence.New(c.ID(), s.key, map[string]string{"product": product, "port": port},
				evidence.KindServiceBanner, net.JoinHostPort(t.Host(), port), proof))
		}
	}
	return out, nil
}

// redisOpen: PING is answered +PONG only when no login is required (otherwise
// -NOAUTH, or -DENIED in protected mode).
func redisOpen(b []byte) (string, string, bool) {
	return "Redis", "PING -> +PONG (no login asked)", string(b) == "+PONG\r\n"
}

var memcachedVersionRe = regexp.MustCompile(`^VERSION (\d[\w.\-]{0,30})\r\n$`)

func memcachedOpen(b []byte) (string, string, bool) {
	m := memcachedVersionRe.FindSubmatch(b)
	if m == nil {
		return "", "", false
	}
	return "Memcached", "version -> VERSION " + string(m[1]) + " (no login asked)", true
}

func dockerOpen(b []byte) (string, string, bool) {
	resp, ok := probe.ParseHTTPAnswer(b)
	if !ok || resp.StatusCode != 200 {
		return "", "", false
	}
	// Engine API GET /version (docs.docker.com/reference/api/engine)
	var v struct {
		Version       string
		APIVersion    string `json:"ApiVersion"`
		MinAPIVersion string
		GitCommit     *string
		Os            string
		Arch          string
	}
	if json.Unmarshal(resp.Body, &v) != nil || v.Version == "" || v.APIVersion == "" || v.GitCommit == nil || v.Os == "" || v.Arch == "" {
		return "", "", false
	}
	return "Docker", fmt.Sprintf("GET /version -> HTTP 200, engine %s, API %s (%s/%s), no login asked",
		evidence.Truncate(v.Version, 40), evidence.Truncate(v.APIVersion, 10), evidence.Truncate(v.Os, 20), evidence.Truncate(v.Arch, 20)), true
}

func elasticsearchOpen(b []byte) (string, string, bool) {
	resp, ok := probe.ParseHTTPAnswer(b)
	if !ok || resp.StatusCode != 200 {
		return "", "", false
	}
	var v struct {
		ClusterName string `json:"cluster_name"`
		Tagline     string `json:"tagline"`
		Version     struct {
			Number string `json:"number"`
		} `json:"version"`
	}
	if json.Unmarshal(resp.Body, &v) != nil || v.ClusterName == "" || v.Version.Number == "" {
		return "", "", false
	}
	product := ""
	switch {
	case v.Tagline == "You Know, for Search":
		product = "Elasticsearch"
	case strings.HasPrefix(v.Tagline, "The OpenSearch Project"):
		product = "OpenSearch"
	default:
		return "", "", false
	}
	return product, "GET / -> HTTP 200, " + product + " " + evidence.Truncate(v.Version.Number, 30) + ", no login asked", true
}

// mongoOpen: {ok: 1, databases: [...]} answers listDatabases only when no login
// is required; with access control on the server says ok: 0, code 13.
func mongoOpen(b []byte) (string, string, bool) {
	doc, ok := mongoBody(b)
	if !ok {
		return "", "", false
	}
	okay, list := false, false
	for len(doc) > 0 {
		typ, name, val, rest, valid := bsonNext(doc)
		if !valid {
			return "", "", false
		}
		switch {
		case name == "ok" && typ == 0x01:
			okay = math.Float64frombits(binary.LittleEndian.Uint64(val)) == 1
		case name == "databases" && typ == 0x04:
			list = true
		}
		doc = rest
	}
	return "MongoDB", "listDatabases (with a filter that matches nothing) -> ok: 1 (no login asked)", okay && list
}

// mongoBody returns the elements of an OP_MSG answer's body document.
func mongoBody(b []byte) ([]byte, bool) {
	const start = 16 + 4 + 1 // header, flags, section kind
	if len(b) < start+5 || int64(binary.LittleEndian.Uint32(b)) > int64(len(b)) ||
		binary.LittleEndian.Uint32(b[12:]) != 2013 || b[start-1] != 0 {
		return nil, false
	}
	doc := b[start:]
	n := int64(binary.LittleEndian.Uint32(doc))
	if n < 5 || n > int64(len(doc)) || doc[n-1] != 0 {
		return nil, false
	}
	return doc[4 : n-1], true
}

// bsonNext splits the first element off a BSON element list. Types a
// listDatabases answer cannot hold end the parse (valid = false).
func bsonNext(b []byte) (typ byte, name string, val, rest []byte, valid bool) {
	typ = b[0]
	end := bytes.IndexByte(b[1:], 0)
	if end < 0 {
		return 0, "", nil, nil, false
	}
	name, b = string(b[1:1+end]), b[2+end:]
	size := int64(-1)
	switch typ {
	case 0x01, 0x09, 0x11, 0x12: // double, date, timestamp, int64
		size = 8
	case 0x10: // int32
		size = 4
	case 0x08: // bool
		size = 1
	case 0x0A: // null
		size = 0
	case 0x07: // ObjectId
		size = 12
	case 0x02, 0x03, 0x04, 0x05: // string, document, array, binary: length first
		if len(b) < 4 {
			return 0, "", nil, nil, false
		}
		size = int64(binary.LittleEndian.Uint32(b))
		switch typ {
		case 0x02:
			size += 4
		case 0x05:
			size += 5
		}
	}
	if size < 0 || size > int64(len(b)) {
		return 0, "", nil, nil, false
	}
	return typ, name, b[:size], b[size:], true
}

// couchdbOpen: GET /_session names what an anonymous caller is. CouchDB grants
// "_admin" to everyone only while no administrator exists (the "admin party" of
// 1.x and 2.x); with one set, the anonymous roles are empty.
func couchdbOpen(b []byte) (string, string, bool) {
	resp, ok := probe.ParseHTTPAnswer(b)
	if !ok || resp.StatusCode != 200 {
		return "", "", false
	}
	var v struct {
		OK      bool `json:"ok"`
		UserCtx *struct {
			Name  *string  `json:"name"`
			Roles []string `json:"roles"`
		} `json:"userCtx"`
		Info struct {
			Handlers []string `json:"authentication_handlers"`
		} `json:"info"`
	}
	if json.Unmarshal(resp.Body, &v) != nil || !v.OK || v.UserCtx == nil || v.UserCtx.Name != nil ||
		len(v.Info.Handlers) == 0 || !slices.Contains(v.UserCtx.Roles, "_admin") {
		return "", "", false
	}
	return "Apache CouchDB", `GET /_session -> HTTP 200, anonymous caller has the "_admin" role (no administrator set)`, true
}

// registryOpen: the Distribution API's base answers 200 only when no login is
// required (401 with a WWW-Authenticate challenge otherwise). The version
// header is the registry's own; a web app on port 5000 does not send it.
func registryOpen(b []byte) (string, string, bool) {
	resp, ok := probe.ParseHTTPAnswer(b)
	if !ok || resp.StatusCode != 200 || resp.Header.Get("Docker-Distribution-Api-Version") != "registry/2.0" {
		return "", "", false
	}
	var v map[string]any
	if json.Unmarshal(resp.Body, &v) != nil || v == nil {
		return "", "", false
	}
	return "Docker registry", "GET /v2/ -> HTTP 200, Docker-Distribution-Api-Version: registry/2.0 (no login asked)", true
}

// cassandraOpen: STARTUP is answered READY only when the server asks no login
// (AllowAllAuthenticator); with one it answers AUTHENTICATE.
func cassandraOpen(b []byte) (string, string, bool) {
	op, body, ok := probe.CQLAnswer(b)
	if !ok || op != probe.CQLOpReady || len(body) != 0 {
		return "", "", false
	}
	return "Apache Cassandra (CQL)", "CQL STARTUP -> READY (no login asked)", true
}
