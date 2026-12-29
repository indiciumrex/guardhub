package probe

// SSH host key: one key exchange with the SSH server on the site's own host, to
// learn the RSA host key it signs with (RFC 4253 §7–8). It is what
// ssh-keyscan does. The scanner sends its name, its list of algorithms and a
// fresh one-time key-exchange value; the server answers with its host key and a
// signature over the exchange, the signature is checked, and the connection is
// closed. No user name is sent, no login is tried, no channel is opened: a
// login could only begin after the key exchange, and the connection ends inside
// it. The port, the name and the host-key algorithms are constants of this
// package; a caller chooses none of them.

import (
	"context"
	"crypto/rsa"
	"errors"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSHRSAHostKeyAlgorithms are the only host-key algorithms SSHRSAHostKey asks
// for, so the server must sign with its RSA key.
var SSHRSAHostKeyAlgorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}

// errHostKeyRead ends the handshake once the host key is known.
var errHostKeyRead = errors.New("probe: host key read, connection closed before any login")

// SSHRSAHostKey runs one key exchange with host's SSH port, asking only for an
// RSA host key, and returns that key once the server's signature over the
// exchange is verified. ErrNoServiceAnswer means no RSA key was obtained (no
// server, no RSA key, or no key exchange both sides support). One operation of
// the scan's budget, the same address guard and timeout as ServiceHello, no
// retries.
func (c *Client) SSHRSAHostKey(ctx context.Context, host string) (*rsa.PublicKey, error) {
	host = strings.ToLower(host)
	if err := c.reserve(ctx, host); err != nil {
		return nil, err
	}
	timeout := min(serviceTimeout, c.opts.Timeout)
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addr := net.JoinHostPort(host, c.ServicePort(ServiceSSH))
	conn, err := c.dialer(host).DialContext(hctx, "tcp", addr)
	if err != nil {
		return nil, serviceErr(ctx, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	stop := context.AfterFunc(hctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	var key ssh.PublicKey
	cfg := &ssh.ClientConfig{
		ClientVersion:     "SSH-2.0-GuardHub_Scanner_1.0",
		HostKeyAlgorithms: SSHRSAHostKeyAlgorithms,
		// called only after the server's signature over this exchange checks out
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			key = k
			return errHostKeyRead
		},
		// no Auth methods: the connection never gets that far
		Config: ssh.Config{
			// the old servers are the ones this is for, so every exchange,
			// cipher and MAC the library knows is offered; none of them carries
			// anything but the exchange itself
			KeyExchanges: sshAll(ssh.SupportedAlgorithms().KeyExchanges, ssh.InsecureAlgorithms().KeyExchanges),
			Ciphers:      sshAll(ssh.SupportedAlgorithms().Ciphers, ssh.InsecureAlgorithms().Ciphers),
			MACs:         sshAll(ssh.SupportedAlgorithms().MACs, ssh.InsecureAlgorithms().MACs),
		},
		Timeout: timeout,
	}
	_, _, _, err = ssh.NewClientConn(conn, addr, cfg)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if key == nil || !errors.Is(err, errHostKeyRead) {
		return nil, ErrNoServiceAnswer
	}
	ck, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return nil, ErrNoServiceAnswer
	}
	pub, ok := ck.CryptoPublicKey().(*rsa.PublicKey)
	if !ok {
		return nil, ErrNoServiceAnswer
	}
	return pub, nil
}

func sshAll(lists ...[]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range lists {
		for _, a := range l {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}
