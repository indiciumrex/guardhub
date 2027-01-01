package checks

// ssh_config: what the SSH server on the site's own host offers before anyone
// logs in (docs/checks/ssh_config.md). One connection to port 22: the scanner
// sends its protocol name, the server answers with its own name and the list of
// algorithms it accepts (RFC 4253 §4.2, §7.1), and the connection is closed. No
// key is exchanged, no user name is sent and no login is tried. When that list
// names an RSA host key, a second connection runs one key exchange that asks for
// only that key and ends as soon as its signature is checked (probe/sshkey.go,
// what ssh-keyscan does): still no user name and no login.
//
//   - ssh_protocol_1_enabled: the server still accepts SSH version 1.
//   - ssh_terrapin_vulnerable: CVE-2023-48795, judged by what the server offers
//     and not by its version, so a patched distribution package is never
//     reported.
//   - ssh_weak_algorithms: it accepts algorithms the standards have retired.
//   - ssh_weak_host_key: its RSA host key is shorter than 2048 bits.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/hksolutions/guardhub/apps/scanner/internal/evidence"
	"github.com/hksolutions/guardhub/apps/scanner/internal/probe"
)

// SSHConfig implements the ssh_config check.
type SSHConfig struct{}

// ID implements Check.
func (SSHConfig) ID() string { return evidence.CheckSshConfig }

// sshWeak: algorithms a server must or should not offer any more. Key exchange:
// RFC 9142 §4 (MUST NOT, SHOULD NOT). RC4: RFC 8758. Ciphers with 64-bit blocks:
// CVE-2016-2183. MD5: RFC 6151. ssh-dss: 1024-bit DSA with SHA-1. Merely ageing
// ones (SHA-1 with a 2048-bit group, hmac-sha1, AES-CBC) are left alone.
var sshWeak = map[string]bool{
	"diffie-hellman-group1-sha1": true, "diffie-hellman-group-exchange-sha1": true, "rsa1024-sha1": true,
	"ssh-dss": true,
	"none":    true, "arcfour": true, "arcfour128": true, "arcfour256": true, "des-cbc": true,
	"3des-cbc": true, "blowfish-cbc": true, "cast128-cbc": true, "idea-cbc": true,
	"hmac-md5": true, "hmac-md5-96": true, "hmac-md5-etm@openssh.com": true, "hmac-md5-96-etm@openssh.com": true,
}

const sshStrictKex = "kex-strict-s-v00@openssh.com"

// sshMinRSABits: RSA keys below 2048 bits are disallowed for signatures
// (NIST SP 800-131A Rev. 2 §3) and fail in ssh-audit.
const sshMinRSABits = 2048

// "SSH-protoversion-softwareversion", printable ASCII (RFC 4253 §4.2)
var sshNameRe = regexp.MustCompile(`^SSH-(\d\.\d{1,2})-([\x20-\x7e]{1,240})$`)

// Run implements Check.
func (c SSHConfig) Run(ctx context.Context, t Target) ([]evidence.Finding, error) {
	answer, err := t.Probe.ServiceHello(ctx, t.Host(), probe.ServiceSSH)
	if errors.Is(err, probe.ErrNoServiceAnswer) {
		return nil, nil // no SSH server here: the usual case
	}
	if errors.Is(err, probe.ErrUnresolvableTarget) {
		return nil, fmt.Errorf("%w: %w", ErrTargetUnreachable, err)
	}
	if err != nil {
		return nil, err
	}
	name, rest, ok := probe.SSHName(answer)
	m := sshNameRe.FindStringSubmatch(name)
	if !ok || m == nil {
		return nil, nil // another protocol
	}
	port := t.Probe.ServicePort(probe.ServiceSSH)
	server := evidence.Truncate(m[2], 60)
	finding := func(key string, params map[string]string, proof string) evidence.Finding {
		params["port"] = port
		return evidence.New(c.ID(), key, params, evidence.KindServiceBanner, net.JoinHostPort(t.Host(), port),
			"SSH-"+m[1]+"-"+server+"\n"+proof)
	}
	var out []evidence.Finding
	// 1.99 means "version 2, and version 1 for old clients" (RFC 4253 §5.1)
	if strings.HasPrefix(m[1], "1.") {
		out = append(out, finding("ssh_protocol_1_enabled", map[string]string{"version": m[1]},
			"The protocol version "+m[1]+" announces support for SSH version 1."))
	}
	offer, ok := parseSSHOffer(rest)
	if !ok {
		return out, nil
	}
	if how := offer.terrapin(); how != "" {
		out = append(out, finding("ssh_terrapin_vulnerable", map[string]string{"algorithms": how},
			"Offers "+how+" without "+sshStrictKex+"."))
	}
	if weak := offer.weak(); len(weak) > 0 {
		list := strings.Join(weak, ", ")
		out = append(out, finding("ssh_weak_algorithms", map[string]string{"algorithms": list, "count": fmt.Sprint(len(weak))},
			"Accepts: "+list))
	}
	if !offer.offersRSAKey() {
		return out, nil
	}
	key, err := t.Probe.SSHRSAHostKey(ctx, t.Host())
	if err != nil {
		if isFatal(ctx, err) {
			return out, err
		}
		return out, nil // no RSA key could be read: nothing is reported
	}
	if bits := key.N.BitLen(); bits < sshMinRSABits {
		out = append(out, finding("ssh_weak_host_key", map[string]string{"bits": fmt.Sprint(bits)},
			fmt.Sprintf("Signed the key exchange with a %d-bit RSA host key.", bits)))
	}
	return out, nil
}

// offersRSAKey: the server names an RSA host-key algorithm, so it has an RSA key.
func (o sshOffer) offersRSAKey() bool {
	for _, k := range o.hostKeys {
		for _, a := range probe.SSHRSAHostKeyAlgorithms {
			if k == a {
				return true
			}
		}
	}
	return false
}

// sshOffer is the part of a server's SSH_MSG_KEXINIT the check judges. Both
// directions of the ciphers and MACs are joined: a session uses each.
type sshOffer struct{ kex, hostKeys, ciphers, macs []string }

// parseSSHOffer reads the first packet after the server's name: length, padding
// length, message 20, a 16-byte cookie, then ten name-lists (RFC 4253 §6, §7.1).
func parseSSHOffer(b []byte) (sshOffer, bool) {
	packet, ok := probe.SSHPacket(b)
	if !ok {
		return sshOffer{}, false
	}
	padding := int(packet[0])
	if len(packet) < 1+1+16+padding || packet[1] != 20 {
		return sshOffer{}, false
	}
	body := packet[1+1+16 : len(packet)-padding]
	var lists [6][]string // kex, host key, ciphers ×2, MACs ×2; the rest is not judged
	for i := range lists {
		if len(body) < 4 {
			return sshOffer{}, false
		}
		n := int64(binary.BigEndian.Uint32(body))
		body = body[4:]
		if n > int64(len(body)) || bytes.ContainsFunc(body[:n], func(r rune) bool { return r <= ' ' || r > '~' }) {
			return sshOffer{}, false
		}
		if n > 0 {
			lists[i] = strings.Split(string(body[:n]), ",")
		}
		body = body[n:]
	}
	return sshOffer{kex: lists[0], hostKeys: lists[1], ciphers: append(lists[2], lists[3]...), macs: append(lists[4], lists[5]...)}, true
}

// terrapin names what makes the server attackable (CVE-2023-48795), "" when it
// is not: strict key exchange stops the attack, and without it only
// ChaCha20-Poly1305 or CBC with an encrypt-then-MAC can be attacked.
func (o sshOffer) terrapin() string {
	for _, k := range o.kex {
		if k == sshStrictKex {
			return ""
		}
	}
	var cbc, etm string
	for _, c := range o.ciphers {
		if c == "chacha20-poly1305@openssh.com" {
			return c
		}
		if cbc == "" && strings.Contains(c, "-cbc") {
			cbc = c
		}
	}
	for _, m := range o.macs {
		if etm == "" && strings.HasSuffix(m, "-etm@openssh.com") {
			etm = m
		}
	}
	if cbc == "" || etm == "" {
		return ""
	}
	return cbc + " + " + etm
}

func (o sshOffer) weak() []string {
	var out []string
	seen := map[string]bool{}
	for _, list := range [][]string{o.kex, o.hostKeys, o.ciphers, o.macs} {
		for _, a := range list {
			if sshWeak[a] && !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}
