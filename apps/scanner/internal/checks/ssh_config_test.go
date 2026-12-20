package checks

import (
	"context"
	"encoding/binary"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// sshAnswer is a server's name line and its SSH_MSG_KEXINIT.
func sshAnswer(name, kex, hostKeys, ciphers, macs string) string {
	body := append([]byte{20}, make([]byte, 16)...)
	for _, l := range []string{kex, hostKeys, ciphers, ciphers, macs, macs, "none", "none", "", ""} {
		body = binary.BigEndian.AppendUint32(body, uint32(len(l)))
		body = append(body, l...)
	}
	body = append(body, 0, 0, 0, 0, 0) // first_kex_packet_follows, reserved
	const padding = 8
	p := binary.BigEndian.AppendUint32(nil, uint32(1+len(body)+padding))
	p = append(p, padding)
	p = append(p, body...)
	return name + "\r\n" + string(append(p, make([]byte, padding)...))
}

func runSSH(t *testing.T, reply string) ([]evidence.Finding, *serviceStub, *probe.Client) {
	t.Helper()
	stub := newServiceStub(t, reply)
	c := probe.New(probe.Options{AllowPrivateHosts: []string{"127.0.0.1"}, HostRPS: 1000, HostBurst: 100,
		Timeout: 500 * time.Millisecond, ServicePorts: map[probe.Service]string{probe.ServiceSSH: stub.port}})
	t.Cleanup(c.Close)
	u, _ := url.Parse("https://127.0.0.1")
	fs, err := SSHConfig{}.Run(context.Background(), Target{Origin: u, Probe: c})
	if err != nil {
		t.Fatal(err)
	}
	validateFindings(t, fs)
	return fs, stub, c
}

func TestSSHConfig(t *testing.T) {
	const (
		v2     = "SSH-2.0-OpenSSH_9.9"
		kex    = "curve25519-sha256,diffie-hellman-group14-sha256"
		strict = kex + ",kex-strict-s-v00@openssh.com"
		keys   = "rsa-sha2-512,ssh-ed25519"
		chacha = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com"
		aes    = "aes256-gcm@openssh.com,aes256-ctr"
		etm    = "hmac-sha2-256-etm@openssh.com,hmac-sha2-256"
	)
	good := sshAnswer(v2, strict, keys, chacha, etm)
	cases := []struct {
		name, reply string
		want        []string
	}{
		{"current server", good, nil},
		{"old server, unpatched", sshAnswer("SSH-2.0-OpenSSH_8.6", kex, keys, chacha, etm), []string{"ssh_terrapin_vulnerable"}},
		{"cbc with encrypt-then-mac", sshAnswer(v2, kex, keys, "aes128-cbc", etm), []string{"ssh_terrapin_vulnerable"}},
		{"cbc without encrypt-then-mac", sshAnswer(v2, kex, keys, "aes128-cbc", "hmac-sha2-256"), nil},
		{"no attackable cipher", sshAnswer(v2, kex, keys, aes, etm), nil},
		{"retired algorithms", sshAnswer(v2, strict+",diffie-hellman-group1-sha1", keys+",ssh-dss", aes+",3des-cbc", etm+",hmac-md5"), []string{"ssh_weak_algorithms"}},
		{"ageing algorithms", sshAnswer(v2, strict+",diffie-hellman-group14-sha1", keys+",ssh-rsa", aes+",aes128-cbc", etm+",hmac-sha1"), nil},
		{"version 1 too", sshAnswer("SSH-1.99-OpenSSH_3.9p1", strict, keys, aes, etm), []string{"ssh_protocol_1_enabled"}},
		{"version 1 only", "SSH-1.5-1.2.27\nProtocol major versions differ.\n", []string{"ssh_protocol_1_enabled"}},
		{"text before the name", "Welcome\r\nAuthorised use only\r\n" + good, nil},
		{"name only", v2 + "\r\n", nil},
		{"offer cut short", good[:len(good)-90], nil},
		{"offer is no packet", v2 + "\r\n" + strings.Repeat("\xff", 200), nil},
		{"list longer than the packet", strings.Replace(good, "\x00\x00\x00\x4c", "\x00\x00\xff\xff", 1), nil},
		{"a web page", "HTTP/1.1 400 Bad Request\r\n\r\n<p>SSH-1.99-OpenSSH_3.9</p>", nil},
		{"a page with the name on its own line", "HTTP/1.1 200 OK\r\n\r\n<pre>\nSSH-1.99-OpenSSH_3.9\n</pre>", nil},
		{"another protocol", "220 mail.example ESMTP\r\n", nil},
		{"silence", "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs, _, _ := runSSH(t, tc.reply)
			requireKeys(t, fs, tc.want...)
		})
	}
}

// Read-only handshake (the founder's condition for non-HTTP ports): the scanner
// sends its protocol name and nothing else, on one connection, whatever the
// server says. No key exchange, no user name, no login.
func TestSSHConfigMessages(t *testing.T) {
	for name, reply := range map[string]string{
		"weak server": sshAnswer("SSH-1.99-Old", "diffie-hellman-group1-sha1", "ssh-dss", "3des-cbc", "hmac-md5"),
		"no ssh":      "220 hello\r\n",
	} {
		_, stub, c := runSSH(t, reply)
		if got := stub.messages(); len(got) != 1 || got[0] != "SSH-2.0-GuardHub_Scanner_1.0\r\n" {
			t.Errorf("%s: sent %q", name, got)
		}
		if c.RequestsUsed() != 1 {
			t.Errorf("%s: %d operations of the budget", name, c.RequestsUsed())
		}
	}
}

// The address guard covers this connection too.
func TestSSHConfigRefusesPrivateAddresses(t *testing.T) {
	c := probe.New(probe.Options{HostRPS: 1000, HostBurst: 100})
	defer c.Close()
	u, _ := url.Parse("https://127.0.0.1")
	if _, err := (SSHConfig{}).Run(context.Background(), Target{Origin: u, Probe: c}); err == nil {
		t.Fatal("a loopback address was dialled")
	}
}
