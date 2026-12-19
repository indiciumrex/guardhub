package checks

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// serviceStub answers the first message on a local port with reply and records it.
type serviceStub struct {
	port string
	mu   sync.Mutex
	got  []string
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
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 2048)
				n, _ := bufio.NewReader(conn).Read(buf)
				s.mu.Lock()
				s.got = append(s.got, string(buf[:n]))
				s.mu.Unlock()
				_, _ = conn.Write([]byte(reply))
			}()
		}
	}()
	return s
}

func (s *serviceStub) messages() []string {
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

// Do no harm: exactly these bytes go to each service, once.
func TestExposedServicesMessages(t *testing.T) {
	stubs, ports := map[probe.Service]*serviceStub{}, map[probe.Service]string{}
	for _, s := range allServices {
		stubs[s] = newServiceStub(t, "no\r\n")
		ports[s] = stubs[s].port
	}
	runServices(t, "https://127.0.0.1", ports)
	get := func(path string) string {
		return "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: " + probe.UserAgent + "\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	}
	want := map[probe.Service]string{
		probe.ServiceRedis: "PING\r\n", probe.ServiceMemcached: "version\r\n",
		probe.ServiceElasticsearch: get("/"), probe.ServiceDocker: get("/version"),
	}
	for s, stub := range stubs {
		msgs := stub.messages()
		if len(msgs) != 1 {
			t.Fatalf("%s: %d messages", s, len(msgs))
		}
		if s == probe.ServiceMongoDB {
			m := msgs[0]
			if int(binary.LittleEndian.Uint32([]byte(m))) != len(m) || !strings.Contains(m, "\x10listDatabases\x00\x01") ||
				!strings.Contains(m, "guardhub-scanner-none") || !strings.Contains(m, "\x08nameOnly\x00\x01") {
				t.Fatalf("mongodb message %q", m)
			}
			continue
		}
		if msgs[0] != want[s] {
			t.Fatalf("%s: sent %q", s, msgs[0])
		}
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
