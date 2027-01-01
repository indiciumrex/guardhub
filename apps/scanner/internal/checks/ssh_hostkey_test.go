package checks

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// recordingConn keeps every byte the scanner sends to the server.
type recordingConn struct {
	net.Conn
	mu  *sync.Mutex
	got *bytes.Buffer
}

func (r recordingConn) Read(b []byte) (int, error) {
	n, err := r.Conn.Read(b)
	r.mu.Lock()
	r.got.Write(b[:n])
	r.mu.Unlock()
	return n, err
}

// sshLab is a real SSH server (golang.org/x/crypto/ssh) with the given host
// keys. Nobody can log in; any attempt is counted.
type sshLab struct {
	port     string
	conns    sync.WaitGroup
	mu       sync.Mutex
	sent     []*bytes.Buffer // per connection, what the scanner sent
	authSeen atomic.Int32
}

func newSSHLab(t *testing.T, keys ...any) *sshLab {
	t.Helper()
	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_9.9",
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, errHostKeyTest
		},
	}
	lab := &sshLab{}
	cfg.AuthLogCallback = func(ssh.ConnMetadata, string, error) { lab.authSeen.Add(1) }
	for _, k := range keys {
		s, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		cfg.AddHostKey(s)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	_, lab.port, _ = net.SplitHostPort(l.Addr().String())
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			buf := &bytes.Buffer{}
			lab.mu.Lock()
			lab.sent = append(lab.sent, buf)
			lab.mu.Unlock()
			lab.conns.Add(1)
			go func() {
				defer lab.conns.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if sc, _, _, err := ssh.NewServerConn(recordingConn{c, &lab.mu, buf}, cfg); err == nil {
					_ = sc.Close()
					t.Error("a session was established")
				}
			}()
		}
	}()
	return lab
}

var errHostKeyTest = errors.New("no login here")

// clientMessages lists the SSH message numbers in what the scanner sent: its
// name line, then unencrypted packets. Encrypted packets would come only after
// NEWKEYS (21), which must never be among them.
func (l *sshLab) clientMessages(t *testing.T) [][]byte {
	t.Helper()
	l.conns.Wait()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out [][]byte
	for _, buf := range l.sent {
		b := buf.Bytes()
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			out = append(out, nil)
			continue
		}
		var types []byte
		for b = b[i+1:]; len(b) >= 6; {
			n := int(binary.BigEndian.Uint32(b))
			if n < 2 || n > len(b)-4 {
				t.Fatalf("not a plain packet: what was sent is encrypted or garbled (%d bytes left)", len(b))
			}
			types = append(types, b[5])
			b = b[4+n:]
		}
		out = append(out, types)
	}
	return out
}

func runSSHLab(t *testing.T, lab *sshLab) ([]evidence.Finding, *probe.Client) {
	t.Helper()
	c := probe.New(probe.Options{AllowPrivateHosts: []string{"127.0.0.1"}, HostRPS: 1000, HostBurst: 100,
		Timeout: 2 * time.Second, ServicePorts: map[probe.Service]string{probe.ServiceSSH: lab.port}})
	t.Cleanup(c.Close)
	u, _ := url.Parse("https://127.0.0.1")
	fs, err := SSHConfig{}.Run(context.Background(), Target{Origin: u, Probe: c})
	if err != nil {
		t.Fatal(err)
	}
	validateFindings(t, fs)
	return fs, c
}

var (
	rsaKeysOnce sync.Once
	rsa1024     *rsa.PrivateKey
	rsa2048     *rsa.PrivateKey
	edKey       ed25519.PrivateKey
	ecKey       *ecdsa.PrivateKey
)

func testKeys(t *testing.T) {
	t.Helper()
	rsaKeysOnce.Do(func() {
		var err error
		if rsa1024, err = rsa.GenerateKey(rand.Reader, 1024); err != nil {
			t.Fatal(err)
		}
		if rsa2048, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			t.Fatal(err)
		}
		_, edKey, _ = ed25519.GenerateKey(rand.Reader)
		ecKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	})
}

func TestSSHHostKeySize(t *testing.T) {
	testKeys(t)
	cases := []struct {
		name  string
		keys  []any
		want  []string
		conns int
	}{
		{"1024-bit RSA next to ed25519", []any{edKey, rsa1024}, []string{"ssh_weak_host_key"}, 2},
		// a client left to its own order would take the ECDSA key
		{"1024-bit RSA next to ECDSA", []any{ecKey, rsa1024}, []string{"ssh_weak_host_key"}, 2},
		{"1024-bit RSA only", []any{rsa1024}, []string{"ssh_weak_host_key"}, 2},
		{"2048-bit RSA", []any{edKey, rsa2048}, nil, 2},
		{"no RSA key: no key exchange", []any{edKey}, nil, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lab := newSSHLab(t, tc.keys...)
			fs, c := runSSHLab(t, lab)
			requireKeys(t, fs, tc.want...)
			for _, f := range fs {
				if f.FindingKey == "ssh_weak_host_key" && f.Params["bits"] != "1024" {
					t.Errorf("bits = %q", f.Params["bits"])
				}
			}
			msgs := lab.clientMessages(t)
			if len(msgs) != tc.conns || c.RequestsUsed() != tc.conns {
				t.Fatalf("%d connections, %d operations of the budget; want %d", len(msgs), c.RequestsUsed(), tc.conns)
			}
			// connection 1: the name line alone. Connection 2: KEXINIT (20) and
			// one key-exchange message (30 ECDH/DH init, 34 group request, 32
			// group init) — never NEWKEYS (21), a service request (5) or a login (50).
			if len(msgs[0]) != 0 {
				t.Errorf("first connection sent messages %v after its name", msgs[0])
			}
			if tc.conns == 2 {
				for _, m := range msgs[1] {
					if m != 20 && m != 30 && m != 32 && m != 34 {
						t.Errorf("key exchange sent message %d (all: %v)", m, msgs[1])
					}
				}
				if len(msgs[1]) < 2 || msgs[1][0] != 20 {
					t.Errorf("key exchange sent %v", msgs[1])
				}
			}
			if lab.authSeen.Load() != 0 {
				t.Error("a login was attempted")
			}
		})
	}
}

// A server that offers an RSA key but cannot complete an exchange (here: the
// stub repeats its canned answer) is not reported.
func TestSSHHostKeyNoExchange(t *testing.T) {
	fs, _, c := runSSH(t, sshAnswer("SSH-2.0-OpenSSH_9.9", "curve25519-sha256,kex-strict-s-v00@openssh.com",
		"rsa-sha2-512", "aes256-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com"))
	requireKeys(t, fs)
	if c.RequestsUsed() != 2 {
		t.Errorf("%d operations of the budget", c.RequestsUsed())
	}
}

// The second connection obeys the address guard too.
func TestSSHHostKeyRefusesPrivateAddresses(t *testing.T) {
	c := probe.New(probe.Options{HostRPS: 1000, HostBurst: 100})
	defer c.Close()
	if _, err := c.SSHRSAHostKey(context.Background(), "127.0.0.1"); err == nil {
		t.Fatal("a loopback address was dialled")
	}
}
