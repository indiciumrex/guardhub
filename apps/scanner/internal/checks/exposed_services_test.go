package checks

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// serviceStub answers the first message on a local port with reply, then keeps
// reading until the client hangs up: got holds every byte of each connection, so
// a second command after the answer would show.
type serviceStub struct {
	port  string
	conns sync.WaitGroup
	mu    sync.Mutex
	got   []string
}

func newServiceStub(t *testing.T, reply string) *serviceStub {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	_, port, _ := net.SplitHostPort(l.Addr().String())
	s := &serviceStub{port: port}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			s.conns.Add(1)
			go func() {
				defer s.conns.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 2048)
				n, _ := conn.Read(buf)
				_, _ = conn.Write([]byte(reply))
				_ = conn.(*net.TCPConn).CloseWrite()
				rest, _ := io.ReadAll(conn)
				s.mu.Lock()
				s.got = append(s.got, string(buf[:n])+string(rest))
				s.mu.Unlock()
			}()
		}
	}()
	return s
}

func (s *serviceStub) messages() []string {
	s.conns.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.got...)
}

// unusedPort is a local port nothing listens on.
func unusedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

var allServices = []probe.Service{
	probe.ServiceRedis, probe.ServiceMemcached, probe.ServiceMongoDB, probe.ServiceElasticsearch, probe.ServiceDocker,
	probe.ServiceCouchDB, probe.ServiceRegistry, probe.ServiceCassandra,
}

// runServices runs the check with the given stand-ins; every other port is closed.
func runServices(t *testing.T, origin string, ports map[probe.Service]string) ([]string, *probe.Client) {
	t.Helper()
	all := map[probe.Service]string{}
	for _, s := range allServices {
		if all[s] = ports[s]; all[s] == "" {
			all[s] = unusedPort(t)
		}
	}
	c := probe.New(probe.Options{AllowPrivateHosts: []string{"127.0.0.1"}, HostRPS: 1000, HostBurst: 100,
		Timeout: 500 * time.Millisecond, ServicePorts: all})
	t.Cleanup(c.Close)
	u, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	found, err := ExposedServices{}.Run(context.Background(), Target{Origin: u, Probe: c})
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, f := range found {
		keys = append(keys, f.FindingKey+"/"+f.Params["product"])
	}
	return keys, c
}

func httpAnswer(status, ctype, body string) string {
	return fmt.Sprintf("HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", status, ctype, len(body), body)
}

func mongoAnswer(elems ...[]byte) string {
	doc := append(make([]byte, 4), bytes.Join(elems, nil)...)
	doc = append(doc, 0)
	binary.LittleEndian.PutUint32(doc, uint32(len(doc)))
	msg := make([]byte, 21)
	binary.LittleEndian.PutUint32(msg[12:], 2013)
	msg = append(msg, doc...)
	binary.LittleEndian.PutUint32(msg, uint32(len(msg)))
	return string(msg)
}

func bsonOK(v float64) []byte {
	return binary.LittleEndian.AppendUint64([]byte("\x01ok\x00"), math.Float64bits(v))
}

var (
	bsonEmptyList = []byte("\x04databases\x00\x05\x00\x00\x00\x00")
	bsonCode13    = []byte("\x10code\x00\x0d\x00\x00\x00")
)

// Engine API /version of a real dockerd (fields shortened).
const dockerVersion = `{"Platform":{"Name":"Docker Engine - Community"},"Components":[],"Version":"27.3.1","ApiVersion":"1.47","MinAPIVersion":"1.24","GitCommit":"41ca978","GoVersion":"go1.22.7","Os":"linux","Arch":"amd64"}`

const esRoot = `{"name":"n1","cluster_name":"lab","cluster_uuid":"x","version":{"number":"8.15.0"},"tagline":"You Know, for Search"}`

const osRoot = `{"name":"n1","cluster_name":"lab","version":{"distribution":"opensearch","number":"2.17.0"},"tagline":"The OpenSearch Project: https://opensearch.org/"}`

// CouchDB 2.3 GET /_session: anonymous, no administrator set (admin party), and with one set.
const (
	couchAdminParty = `{"ok":true,"userCtx":{"name":null,"roles":["_admin"]},"info":{"authentication_handlers":["cookie","default"]}}`
	couchSecured    = `{"ok":true,"userCtx":{"name":null,"roles":[]},"info":{"authentication_handlers":["cookie","default"]}}`
	couchLoggedIn   = `{"ok":true,"userCtx":{"name":"admin","roles":["_admin"]},"info":{"authentication_handlers":["cookie","default"],"authenticated":"cookie"}}`
)

func registryAnswer(status, header, body string) string {
	return fmt.Sprintf("HTTP/1.1 %s\r\nContent-Type: application/json; charset=utf-8\r\n%sContent-Length: %d\r\n\r\n%s", status, header, len(body), body)
}

// cqlAnswer is a v4 response frame on stream 0.
func cqlAnswer(version, op byte, body string) string {
	f := []byte{version, 0, 0, 0, op}
	f = binary.BigEndian.AppendUint32(f, uint32(len(body)))
	return string(f) + body
}

const cqlAuthenticator = "\x00\x2forg.apache.cassandra.auth.PasswordAuthenticator"

func TestExposedServices(t *testing.T) {
	page := httpAnswer("200 OK", "text/html", spaShell)
	cases := []struct {
		name    string
		service probe.Service
		reply   string
		want    string
	}{
		{"redis open", probe.ServiceRedis, "+PONG\r\n", "redis_open/Redis"},
		{"redis password", probe.ServiceRedis, "-NOAUTH Authentication required.\r\n", ""},
		{"redis protected mode", probe.ServiceRedis, "-DENIED Redis is running in protected mode\r\n", ""},
		{"redis port speaks HTTP", probe.ServiceRedis, page, ""},
		{"redis port greets with another protocol", probe.ServiceRedis, "220 +PONG mail ready\r\n", ""},
		{"memcached open", probe.ServiceMemcached, "VERSION 1.6.32\r\n", "memcached_open/Memcached"},
		{"memcached with a login (SASL)", probe.ServiceMemcached, "CLIENT_ERROR unauthenticated\r\n", ""},
		{"memcached other protocol", probe.ServiceMemcached, "ERROR\r\n", ""},
		{"memcached no version number", probe.ServiceMemcached, "VERSION unknown\r\n", ""},
		{"mongodb open", probe.ServiceMongoDB, mongoAnswer(bsonEmptyList, bsonOK(1)), "mongodb_open/MongoDB"},
		{"mongodb login required", probe.ServiceMongoDB, mongoAnswer(bsonOK(0), bsonCode13), ""},
		{"mongodb ok without a list", probe.ServiceMongoDB, mongoAnswer(bsonOK(1)), ""},
		{"mongodb list but not ok", probe.ServiceMongoDB, mongoAnswer(bsonEmptyList, bsonOK(0)), ""},
		{"mongodb truncated", probe.ServiceMongoDB, mongoAnswer(bsonEmptyList, bsonOK(1))[:40], ""},
		{"mongodb port speaks HTTP", probe.ServiceMongoDB, "HTTP/1.0 200 OK\r\n\r\nIt looks like you are trying to access MongoDB over HTTP on the native driver port.", ""},
		{"elasticsearch open", probe.ServiceElasticsearch, httpAnswer("200 OK", "application/json", esRoot), "elasticsearch_open/Elasticsearch"},
		{"opensearch open", probe.ServiceElasticsearch, httpAnswer("200 OK", "application/json", osRoot), "elasticsearch_open/OpenSearch"},
		{"elasticsearch body ends with the connection", probe.ServiceElasticsearch, "HTTP/1.0 200 OK\r\n\r\n" + esRoot, "elasticsearch_open/Elasticsearch"},
		{"elasticsearch login required", probe.ServiceElasticsearch, httpAnswer("401 Unauthorized", "application/json", esRoot), ""},
		{"a page quoting the tagline", probe.ServiceElasticsearch, httpAnswer("200 OK", "text/html", "<p>"+esRoot+"</p>"), ""},
		{"other JSON on 9200", probe.ServiceElasticsearch, httpAnswer("200 OK", "application/json", `{"version":{"number":"1"},"cluster_name":"x"}`), ""},
		{"docker open", probe.ServiceDocker, httpAnswer("200 OK", "application/json", dockerVersion), "docker_api_open/Docker"},
		{"docker behind a login", probe.ServiceDocker, httpAnswer("403 Forbidden", "application/json", dockerVersion), ""},
		{"docker port wants TLS", probe.ServiceDocker, "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n", ""},
		{"another product's /version", probe.ServiceDocker, httpAnswer("200 OK", "application/json", `{"Version":"1.2","GitCommit":"a"}`), ""},
		{"docker port serves the site", probe.ServiceDocker, page, ""},
		{"couchdb admin party", probe.ServiceCouchDB, httpAnswer("200 OK", "application/json", couchAdminParty), "couchdb_open/Apache CouchDB"},
		{"couchdb with an administrator", probe.ServiceCouchDB, httpAnswer("200 OK", "application/json", couchSecured), ""},
		{"couchdb names a logged-in user", probe.ServiceCouchDB, httpAnswer("200 OK", "application/json", couchLoggedIn), ""},
		{"couchdb require_valid_user", probe.ServiceCouchDB, httpAnswer("401 Unauthorized", "application/json", `{"error":"unauthorized","reason":"Authentication required."}`), ""},
		{"couchdb answer without handlers", probe.ServiceCouchDB, httpAnswer("200 OK", "application/json", `{"ok":true,"userCtx":{"name":null,"roles":["_admin"]}}`), ""},
		{"a page quoting couchdb", probe.ServiceCouchDB, httpAnswer("200 OK", "text/html", "<pre>"+couchAdminParty+"</pre>"), ""},
		{"couchdb port serves the site", probe.ServiceCouchDB, page, ""},
		{"registry open", probe.ServiceRegistry, registryAnswer("200 OK", "Docker-Distribution-Api-Version: registry/2.0\r\n", "{}"), "docker_registry_open/Docker registry"},
		{"registry login required", probe.ServiceRegistry, registryAnswer("401 Unauthorized", "Docker-Distribution-Api-Version: registry/2.0\r\nWww-Authenticate: Basic realm=\"lab\"\r\n", `{"errors":[{"code":"UNAUTHORIZED"}]}`), ""},
		{"web app on 5000 answers /v2/", probe.ServiceRegistry, httpAnswer("200 OK", "application/json", "{}"), ""},
		{"registry header but a page", probe.ServiceRegistry, registryAnswer("200 OK", "Docker-Distribution-Api-Version: registry/2.0\r\n", "<html></html>"), ""},
		{"registry port serves the site", probe.ServiceRegistry, page, ""},
		{"cassandra open", probe.ServiceCassandra, cqlAnswer(0x84, 0x02, ""), "cassandra_open/Apache Cassandra (CQL)"},
		{"cassandra login required", probe.ServiceCassandra, cqlAnswer(0x84, 0x03, cqlAuthenticator), ""},
		{"cassandra protocol error", probe.ServiceCassandra, cqlAnswer(0x84, 0x00, "\x00\x00\x00\x0a\x00\x04nope"), ""},
		{"a v3 server", probe.ServiceCassandra, cqlAnswer(0x83, 0x02, ""), ""},
		{"ready with a body", probe.ServiceCassandra, cqlAnswer(0x84, 0x02, "x"), ""},
		{"cassandra truncated", probe.ServiceCassandra, cqlAnswer(0x84, 0x02, "")[:6], ""},
		{"cassandra port speaks HTTP", probe.ServiceCassandra, page, ""},
		{"accepts and says nothing", probe.ServiceRedis, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stub := newServiceStub(t, c.reply)
			got, _ := runServices(t, "https://127.0.0.1", map[probe.Service]string{c.service: stub.port})
			if strings.Join(got, ",") != c.want {
				t.Fatalf("got %v, want %q", got, c.want)
			}
		})
	}
}

// One connection and one request of the budget per service, also when nothing answers.
func TestExposedServicesOneRequestPerService(t *testing.T) {
	got, c := runServices(t, "https://127.0.0.1", nil)
	if len(got) != 0 || c.RequestsUsed() != len(allServices) {
		t.Fatalf("findings %v, requests %d", got, c.RequestsUsed())
	}
}

// Read-only handshake (the founder's condition for non-HTTP ports): these bytes,
// and no others, reach each service on one connection, whether it refuses or
// answers without a login. PING, version, listDatabases, four GETs and CQL STARTUP: no login,
// no write, no command that changes or returns stored data.
func TestExposedServicesMessages(t *testing.T) {
	get := func(path string) string {
		return "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: " + probe.UserAgent + "\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	}
	want := map[probe.Service]string{
		probe.ServiceRedis:         "PING\r\n",
		probe.ServiceMemcached:     "version\r\n",
		probe.ServiceElasticsearch: get("/"),
		probe.ServiceDocker:        get("/version"),
		probe.ServiceCouchDB:       get("/_session"),
		probe.ServiceRegistry:      get("/v2/"),
		// STARTUP {CQL_VERSION: "3.0.0"}, protocol v4, stream 0: no login, no query
		probe.ServiceCassandra: "\x04\x00\x00\x00\x01\x00\x00\x00\x16" + "\x00\x01" + "\x00\x0bCQL_VERSION" + "\x00\x053.0.0",
		// OP_MSG, 165 bytes: {listDatabases: 1, nameOnly: true, filter: {name:
		// "guardhub-scanner-none"}, $db: "admin", $readPreference: {mode: "primaryPreferred"}}
		probe.ServiceMongoDB: "\xa5\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xdd\x07\x00\x00" + "\x00\x00\x00\x00\x00" +
			"\x90\x00\x00\x00" + "\x10listDatabases\x00\x01\x00\x00\x00" + "\x08nameOnly\x00\x01" +
			"\x03filter\x00\x25\x00\x00\x00\x02name\x00\x16\x00\x00\x00guardhub-scanner-none\x00\x00" +
			"\x02$db\x00\x06\x00\x00\x00admin\x00" +
			"\x03$readPreference\x00\x20\x00\x00\x00\x02mode\x00\x11\x00\x00\x00primaryPreferred\x00\x00" + "\x00",
	}
	open := map[probe.Service]string{
		probe.ServiceRedis:         "+PONG\r\n",
		probe.ServiceMemcached:     "VERSION 1.6.32\r\n",
		probe.ServiceElasticsearch: httpAnswer("200 OK", "application/json", esRoot),
		probe.ServiceDocker:        httpAnswer("200 OK", "application/json", dockerVersion),
		probe.ServiceMongoDB:       mongoAnswer(bsonEmptyList, bsonOK(1)),
		probe.ServiceCouchDB:       httpAnswer("200 OK", "application/json", couchAdminParty),
		probe.ServiceRegistry:      registryAnswer("200 OK", "Docker-Distribution-Api-Version: registry/2.0\r\n", "{}"),
		probe.ServiceCassandra:     cqlAnswer(0x84, 0x02, ""),
	}
	if len(exposedServices) != len(want) || len(allServices) != len(want) {
		t.Fatalf("a service without an expected message: %d run, %d listed, %d expected", len(exposedServices), len(allServices), len(want))
	}
	for name, answers := range map[string]map[probe.Service]string{"refused": nil, "open": open} {
		t.Run(name, func(t *testing.T) {
			stubs, ports := map[probe.Service]*serviceStub{}, map[probe.Service]string{}
			for _, s := range allServices {
				reply := "no\r\n"
				if answers != nil {
					reply = answers[s]
				}
				stubs[s] = newServiceStub(t, reply)
				ports[s] = stubs[s].port
			}
			got, _ := runServices(t, "https://127.0.0.1", ports)
			if answers != nil && len(got) != len(want) {
				t.Fatalf("open services reported: %v", got)
			}
			for s, stub := range stubs {
				if msgs := stub.messages(); len(msgs) != 1 || msgs[0] != want[s] {
					t.Fatalf("%s: sent %q, want exactly %q", s, msgs, want[s])
				}
			}
		})
	}
}

// A site that itself runs on a service port is open_admin's to judge.
func TestExposedServicesSkipsTheOriginPort(t *testing.T) {
	stub := newServiceStub(t, httpAnswer("200 OK", "application/json", esRoot))
	got, _ := runServices(t, "http://127.0.0.1:"+stub.port, map[probe.Service]string{probe.ServiceElasticsearch: stub.port})
	if len(got) != 0 || len(stub.messages()) != 0 {
		t.Fatalf("got %v, asked %d times", got, len(stub.messages()))
	}
}

// The address guard covers these connections too.
func TestExposedServicesRefusesPrivateAddresses(t *testing.T) {
	c := probe.New(probe.Options{HostRPS: 1000, HostBurst: 100})
	defer c.Close()
	u, _ := url.Parse("https://127.0.0.1")
	if _, err := (ExposedServices{}).Run(context.Background(), Target{Origin: u, Probe: c}); err == nil {
		t.Fatal("a loopback address was dialled")
	}
}
