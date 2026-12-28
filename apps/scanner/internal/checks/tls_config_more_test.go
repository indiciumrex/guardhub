package checks

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// The fixtures in testdata/tls_config are the raw bytes real servers sent in
// answer to this check's own ClientHellos: nginx 1.24.0 built with OpenSSL
// 1.0.2u (the stack test_corpus/oldtls builds), configured as the lab's
// tls-ssl3, tls-comp, tls-dh1024 and tls-dh2048 targets.
func flight(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "tls_config", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseRealServerFlights(t *testing.T) {
	cases := []struct {
		file        string
		dhe         bool
		version     uint16
		suite       uint16
		compression byte
		dhBits      int
	}{
		{"ssl3-accepted.bin", false, 0x0300, 0xC013, 0, 0},
		{"deflate-chosen.bin", false, 0x0303, 0xC02F, 1, 0},
		{"deflate-ignored.bin", false, 0x0303, 0xC02F, 0, 0},
		{"dhe-1024.bin", true, 0x0303, 0x009E, 0, 1024},
		{"dhe-2048.bin", true, 0x0303, 0x009E, 0, 2048},
	}
	for _, c := range cases {
		res, done := probe.ParseServerFlight(flight(t, c.file), c.dhe)
		if !done || res.Outcome != probe.HelloAccepted || res.Version != c.version || res.CipherSuite != c.suite ||
			res.Compression != c.compression || res.DHPrimeBits != c.dhBits {
			t.Errorf("%s: done=%v %+v", c.file, done, res)
		}
	}
	// a flight cut before the ServerKeyExchange is not done yet
	b := flight(t, "dhe-1024.bin")
	if res, done := probe.ParseServerFlight(b[:len(b)-40], true); done {
		t.Errorf("cut flight: %+v", res)
	}
}

// helloKind tells this check's probes apart by their ClientHello.
func helloKind(rec []byte) string {
	hs := rec[5:]
	if len(hs) < 39 {
		return ""
	}
	if binary.BigEndian.Uint16(hs[4:6]) == 0x0300 {
		return "ssl3"
	}
	p := 38
	p += 1 + int(hs[p])
	if len(hs) < p+2 {
		return ""
	}
	l := int(binary.BigEndian.Uint16(hs[p : p+2]))
	suites := hs[p+2 : p+2+l]
	p += 2 + l
	if len(hs) > p+1 && int(hs[p]) >= 2 && hs[p+1] == 1 {
		return "deflate"
	}
	if len(suites) >= 2 && binary.BigEndian.Uint16(suites[0:2]) == suitesDHE[0] {
		return "dhe"
	}
	return ""
}

// replayListener answers the hello kinds in replies with captured bytes (an
// empty reply closes the connection, as the real server did) and every other
// hello with a real crypto/tls handshake on cfg.
func replayListener(t *testing.T, cfg *tls.Config, replies map[string][]byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(conn)
				hdr, err := br.Peek(5)
				if err != nil {
					return
				}
				rec, err := br.Peek(5 + int(binary.BigEndian.Uint16(hdr[3:5])))
				if err != nil {
					return
				}
				if b, ok := replies[helloKind(rec)]; ok {
					_, _ = conn.Write(b)
					return
				}
				srv := tls.Server(&prefixConn{Conn: conn, r: br}, cfg)
				_ = srv.Handshake()
				_ = srv.Close()
			}(conn)
		}
	}()
	return "https://" + ln.Addr().String()
}

func modernCfg(t *testing.T) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t, keyEC256)}}
}

func TestTLSConfigSSL3(t *testing.T) {
	fs := run(t, TLSConfig{}, replayListener(t, modernCfg(t), map[string][]byte{"ssl3": flight(t, "ssl3-accepted.bin")}))
	f := findKey(t, fs, "sslv3_supported")
	if f.Params["suite"] != "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" {
		t.Fatalf("%v", f.Params)
	}
	// the real server with SSL 3.0 off closed the connection
	for _, k := range runTLSConfig(t, replayListener(t, modernCfg(t), map[string][]byte{"ssl3": flight(t, "ssl3-refused.bin")})) {
		if k == "sslv3_supported" {
			t.Fatal("a closed connection is a refusal")
		}
	}
	// a server answering an SSL 3.0 hello with TLS 1.0 does not speak SSL 3.0
	for _, k := range runTLSConfig(t, replayListener(t, modernCfg(t), map[string][]byte{"ssl3": serverHelloV(0x0301, 0xC013, 0)})) {
		if k == "sslv3_supported" {
			t.Fatal("only a 3.0 ServerHello counts")
		}
	}
}

func TestTLSConfigCompression(t *testing.T) {
	fs := run(t, TLSConfig{}, replayListener(t, modernCfg(t), map[string][]byte{"deflate": flight(t, "deflate-chosen.bin")}))
	findKey(t, fs, "tls_compression_enabled")
	for _, k := range runTLSConfig(t, replayListener(t, modernCfg(t), map[string][]byte{"deflate": flight(t, "deflate-ignored.bin")})) {
		if k == "tls_compression_enabled" {
			t.Fatal("null compression chosen: not reported")
		}
	}
	// DEFLATE with a suite we did not offer proves nothing
	for _, k := range runTLSConfig(t, replayListener(t, modernCfg(t), map[string][]byte{"deflate": serverHelloV(0x0303, 0x0005, 1)})) {
		if k == "tls_compression_enabled" {
			t.Fatal("unoffered suite must not count")
		}
	}
}

func TestTLSConfigWeakDH(t *testing.T) {
	fs := run(t, TLSConfig{}, replayListener(t, modernCfg(t), map[string][]byte{"dhe": flight(t, "dhe-1024.bin")}))
	if f := findKey(t, fs, "weak_dh_params"); f.Params["bits"] != "1024" {
		t.Fatalf("%v", f.Params)
	}
	for _, k := range runTLSConfig(t, replayListener(t, modernCfg(t), map[string][]byte{"dhe": flight(t, "dhe-2048.bin")})) {
		if k == "weak_dh_params" {
			t.Fatal("2048-bit group: not reported")
		}
	}
}

// Go's crypto/tls (no DHE, no SSL 3.0, no compression) stays clean under the
// three new probes: TestTLSConfigModernServerIsClean covers it; this checks the
// probes actually ran against it.
func TestTLSConfigNewProbesRunOnModernServer(t *testing.T) {
	url := replayListener(t, modernCfg(t), nil)
	if ks := runTLSConfig(t, url); len(ks) != 0 {
		t.Fatalf("modern server: %v", ks)
	}
}

// serverHelloV is a ServerHello record with the given version, suite and
// compression method (record version 3.1).
func serverHelloV(version, suite uint16, comp byte) []byte {
	b := []byte{byte(version >> 8), byte(version)}
	b = append(b, make([]byte, 32)...)
	b = append(b, 0, byte(suite>>8), byte(suite), comp)
	hs := append([]byte{2, 0, byte(len(b) >> 8), byte(len(b))}, b...)
	return append([]byte{22, 3, 1, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}
