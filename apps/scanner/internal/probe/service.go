package probe

// Service hello: one connection to a fixed, well-known port, one fixed
// read-only message, the first answer, close. Used by exposed_services to learn
// whether a data store or the Docker API answers anyone, and by ssh_config to read
// what an SSH server offers before a login. The messages and ports
// are constants of this file, not parameters: no caller can send anything else
// to a non-HTTP port. No login is tried, nothing is written, no stored data is
// asked for. Same IP guard, budget and rate limit as every other probe; no
// retries, and a short timeout because a firewalled port never answers.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Service is a service ServiceHello knows how to greet.
type Service string

// The services of ServiceHello.
const (
	ServiceRedis         Service = "redis"
	ServiceMemcached     Service = "memcached"
	ServiceMongoDB       Service = "mongodb"
	ServiceElasticsearch Service = "elasticsearch"
	ServiceDocker        Service = "docker"
	ServiceCouchDB       Service = "couchdb"
	ServiceRegistry      Service = "docker-registry"
	ServiceCassandra     Service = "cassandra"
	ServiceSSH           Service = "ssh"
)

const (
	serviceTimeout = 4 * time.Second
	serviceReadCap = 64 << 10
)

// ErrNoServiceAnswer: nothing usable answered on the port (closed, filtered, or
// the connection ended without a byte). For a data store that is the good case.
var ErrNoServiceAnswer = errors.New("probe: no answer on the service port")

type serviceSpec struct {
	port string
	// hello builds the message for host; done reports whether the answer read
	// so far is complete.
	hello func(host string) []byte
	done  func(answer []byte) bool
}

var serviceSpecs = map[Service]serviceSpec{
	// PING: +PONG without a login, -NOAUTH or -DENIED otherwise.
	ServiceRedis: {"6379", fixedHello("PING\r\n"), lineDone},
	// version: the server's version string.
	ServiceMemcached: {"11211", fixedHello("version\r\n"), lineDone},
	// listDatabases needs a login when access control is on. The filter matches
	// no database, so an open server answers with an empty list, not its names.
	ServiceMongoDB: {"27017", func(string) []byte { return mongoListNone() }, mongoDone},
	// The REST root: name and version, or 401 when security is on.
	ServiceElasticsearch: {"9200", httpHello("/"), httpDone},
	// The Engine API's version document; the API has no login of its own.
	ServiceDocker: {"2375", httpHello("/version"), httpDone},
	// Who the anonymous caller is: CouchDB names the roles it grants without a
	// login, "_admin" when no administrator was ever set ("admin party").
	ServiceCouchDB: {"5984", httpHello("/_session"), httpDone},
	// The registry API's base: 200 when anyone may use it, 401 with a login.
	ServiceRegistry: {"5000", httpHello("/v2/"), httpDone},
	// CQL STARTUP (native protocol v4): READY when no login is required,
	// AUTHENTICATE otherwise. No query is sent.
	ServiceCassandra: {"9042", func(string) []byte { return cqlStartup() }, cqlDone},
	// The client's name (RFC 4253 §4.2). The server sends its own and then its
	// list of algorithms without being asked; a login would come much later.
	ServiceSSH: {"22", fixedHello("SSH-2.0-GuardHub_Scanner_1.0\r\n"), sshDone},
}

// ServicePort is the port ServiceHello connects to for s.
func (c *Client) ServicePort(s Service) string {
	if p := c.opts.ServicePorts[s]; p != "" {
		return p
	}
	return serviceSpecs[s].port
}

// ServiceHello sends s's fixed message to host and returns the first answer (at
// most 64 KiB). ErrNoServiceAnswer means nothing answered.
func (c *Client) ServiceHello(ctx context.Context, host string, s Service) ([]byte, error) {
	spec, ok := serviceSpecs[s]
	if !ok {
		return nil, fmt.Errorf("probe: unknown service %q", s)
	}
	host = strings.ToLower(host)
	if err := c.reserve(ctx, host); err != nil {
		return nil, err
	}
	timeout := min(serviceTimeout, c.opts.Timeout)
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := c.dialer(host).DialContext(hctx, "tcp", net.JoinHostPort(host, c.ServicePort(s)))
	if err != nil {
		return nil, serviceErr(ctx, err)
	}
	defer conn.Close()
	// cancelling the scan ends a read that is waiting
	stop := context.AfterFunc(hctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if _, err := conn.Write(spec.hello(host)); err != nil {
		return nil, serviceErr(ctx, err)
	}
	var answer []byte
	tmp := make([]byte, 4096)
	for len(answer) < serviceReadCap && !spec.done(answer) {
		n, err := conn.Read(tmp)
		answer = append(answer, tmp[:n]...)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			break // what arrived before the close or the timeout is the answer
		}
	}
	if len(answer) == 0 {
		return nil, ErrNoServiceAnswer
	}
	return answer, nil
}

// serviceErr keeps the errors that must stop a check (cancelled scan, refused
// address, unknown host); any other failure only means the port does not answer.
func serviceErr(ctx context.Context, err error) error {
	var dns *net.DNSError
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, ErrBlockedAddress):
		return err
	case errors.As(err, &dns):
		return fmt.Errorf("%w: %s", ErrUnresolvableTarget, dns.Err)
	}
	return ErrNoServiceAnswer
}

func fixedHello(msg string) func(string) []byte {
	return func(string) []byte { return []byte(msg) }
}

func httpHello(path string) func(string) []byte {
	return func(host string) []byte {
		return []byte("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + UserAgent +
			"\r\nAccept: */*\r\nConnection: close\r\n\r\n")
	}
}

func lineDone(b []byte) bool { return bytes.IndexByte(b, '\n') >= 0 }

// httpDone: a complete response whose end the headers announce. A body that ends
// with the connection is read until the server closes it.
func httpDone(b []byte) bool {
	a, ok := ParseHTTPAnswer(b)
	return ok && a.sized
}

// HTTPAnswer is the HTTP response in a ServiceHello answer.
type HTTPAnswer struct {
	StatusCode int
	Header     http.Header
	Body       []byte
	sized      bool // the headers say where the body ends
}

// ParseHTTPAnswer reads an HTTP response and its body from a ServiceHello answer.
func ParseHTTPAnswer(b []byte) (HTTPAnswer, bool) {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil {
		return HTTPAnswer{}, false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return HTTPAnswer{}, false
	}
	return HTTPAnswer{resp.StatusCode, resp.Header, body, resp.ContentLength >= 0 || len(resp.TransferEncoding) > 0}, true
}

// SSHName finds the server's name line ("SSH-2.0-...") and returns it with the
// bytes after it. A server may send other lines first (RFC 4253 §4.2); an HTTP
// response is not such a greeting.
func SSHName(b []byte) (name string, rest []byte, ok bool) {
	if bytes.HasPrefix(b, []byte("HTTP/")) {
		return "", nil, false
	}
	for range 50 {
		line, after, found := bytes.Cut(b, []byte("\n"))
		if !found {
			return "", nil, false
		}
		if bytes.HasPrefix(line, []byte("SSH-")) {
			return strings.TrimSuffix(string(line), "\r"), after, true
		}
		b = after
	}
	return "", nil, false
}

// SSHPacket returns the first unencrypted packet in b without its length field
// (RFC 4253 §6; 35000 bytes is the size every implementation must accept).
func SSHPacket(b []byte) ([]byte, bool) {
	if len(b) < 4 {
		return nil, false
	}
	n := int64(binary.BigEndian.Uint32(b))
	if n < 2 || n > 35000 || n > int64(len(b)-4) {
		return nil, false
	}
	return b[4 : 4+n], true
}

func sshDone(b []byte) bool {
	_, rest, ok := SSHName(b)
	if !ok {
		return false
	}
	_, ok = SSHPacket(rest)
	return ok
}

const (
	mongoHeaderLen = 16
	mongoOpMsg     = 2013
)

func mongoDone(b []byte) bool {
	return len(b) >= 4 && uint32(len(b)) >= binary.LittleEndian.Uint32(b) //nolint:gosec // len(b) <= 64 KiB
}

// mongoListNone is OP_MSG {listDatabases: 1, nameOnly: true,
// filter: {name: "guardhub-scanner-none"}, $db: "admin",
// $readPreference: {mode: "primaryPreferred"}} (the last so that a replica set's
// secondary answers too).
func mongoListNone() []byte {
	doc := bsonDoc(
		bsonInt32("listDatabases", 1),
		append([]byte("\x08nameOnly\x00"), 1),
		append([]byte("\x03filter\x00"), bsonDoc(bsonString("name", "guardhub-scanner-none"))...),
		bsonString("$db", "admin"),
		append([]byte("\x03$readPreference\x00"), bsonDoc(bsonString("mode", "primaryPreferred"))...),
	)
	msg := make([]byte, mongoHeaderLen, mongoHeaderLen+5+len(doc))
	binary.LittleEndian.PutUint32(msg[4:], 1) // request id
	binary.LittleEndian.PutUint32(msg[12:], mongoOpMsg)
	msg = append(msg, 0, 0, 0, 0, 0) // flags, then one section of kind 0 (body)
	msg = append(msg, doc...)
	binary.LittleEndian.PutUint32(msg, uint32(len(msg))) //nolint:gosec // a constant of about 150 bytes
	return msg
}

func bsonDoc(elems ...[]byte) []byte {
	out := append(make([]byte, 4), bytes.Join(elems, nil)...)
	out = append(out, 0)
	binary.LittleEndian.PutUint32(out, uint32(len(out))) //nolint:gosec // constants only
	return out
}

func bsonInt32(name string, v uint32) []byte {
	return binary.LittleEndian.AppendUint32([]byte("\x10"+name+"\x00"), v)
}

func bsonString(name, v string) []byte {
	out := binary.LittleEndian.AppendUint32([]byte("\x02"+name+"\x00"), uint32(len(v)+1)) //nolint:gosec // constants only
	return append(append(out, v...), 0)
}

// CQL native protocol v4 (cassandra.apache.org, native_protocol_v4.spec).
const (
	cqlHeaderLen      = 9
	cqlOpStartup      = 0x01
	cqlRequestV4      = 0x04
	cqlResponseV4     = 0x84
	CQLOpReady        = 0x02
	CQLOpAuthenticate = 0x03
)

// cqlStartup is the STARTUP frame {CQL_VERSION: "3.0.0"} on stream 0: the
// first message every client sends. It opens no session and runs no query.
func cqlStartup() []byte {
	body := binary.BigEndian.AppendUint16(nil, 1)
	for _, v := range []string{"CQL_VERSION", "3.0.0"} {
		body = binary.BigEndian.AppendUint16(body, uint16(len(v))) //nolint:gosec // constants only
		body = append(body, v...)
	}
	frame := []byte{cqlRequestV4, 0, 0, 0, cqlOpStartup}
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(body))) //nolint:gosec // constants only
	return append(frame, body...)
}

func cqlDone(b []byte) bool {
	return len(b) >= cqlHeaderLen && int64(len(b)) >= cqlHeaderLen+int64(binary.BigEndian.Uint32(b[5:]))
}

// CQLAnswer returns the opcode and body of a v4 response to stream 0.
func CQLAnswer(b []byte) (op byte, body []byte, ok bool) {
	if len(b) < cqlHeaderLen || b[0] != cqlResponseV4 || b[2] != 0 || b[3] != 0 {
		return 0, nil, false
	}
	n := int64(binary.BigEndian.Uint32(b[5:]))
	if n > int64(len(b)-cqlHeaderLen) {
		return 0, nil, false
	}
	return b[4], b[cqlHeaderLen : cqlHeaderLen+n], true
}
