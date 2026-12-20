# Check `ssh_config` — what the SSH server offers before a login

- **Code:** `apps/scanner/internal/checks/ssh_config.go`, message in `apps/scanner/internal/probe/service.go` · tests: `ssh_config_test.go`
- **i18n:** `checks.json` → `ssh_config` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0063, starter plan). It connects to a port other than the site's own, so it runs **only on a site whose ownership is verified**: it is not on the observe-only list, and there is no other path without proof (ADR-0001, ADR-0003)

## What it detects

| Finding key | Severity | When |
|---|---|---|
| `ssh_protocol_1_enabled` | high | the name line says protocol 1.x; 1.99 means versions 2 and 1 (RFC 4253 §5.1) |
| `ssh_terrapin_vulnerable` | medium | ChaCha20-Poly1305, or CBC with an encrypt-then-MAC, is offered without strict key exchange (CVE-2023-48795) |
| `ssh_weak_algorithms` | low | retired algorithms are accepted: the 1024-bit group, SHA-1 group exchange and rsa1024 (RFC 9142), ssh-dss, RC4 (RFC 8758), ciphers with 64-bit blocks, MD5, no encryption |

## How it works (read only)

One TCP connection to port 22. The scanner sends one fixed line, `SSH-2.0-GuardHub_Scanner_1.0`. The server
answers with its own name and, without being asked, the list of algorithms it accepts. Then the connection is
closed: at most 64 KiB, 4 seconds, one operation of the scan's budget, no retries.

- No key is exchanged, no user name is sent, no login is tried. The port and the line are constants in
  `probe/service.go`; no caller can send anything else.
- Proven by tests: `TestSSHConfigMessages` compares every byte the server receives;
  `apps/api/tests/integration/test_exposed_services_ownership.py` tries every way to start a site scan without
  an ownership proof and finds nothing queued.
- The server's log shows one connection that ended before a login.

## Not reported (false-positive discipline)

- a server's version or age: distributions fix OpenSSH without changing its version number. Terrapin is judged
  by the protection the server announces, so a patched package is never reported;
- ageing but accepted algorithms: SHA-1 with the 2048-bit group, `hmac-sha1`, `ssh-rsa`, AES-CBC by itself;
- another protocol on port 22, even one quoting an SSH name; a closed or silent port.

## Outside the declared scope

- whether passwords are accepted, and which: the server only says so after a login has begun;
- SSH on other ports; the size of host keys (known only after a key exchange);
- whose server it is: behind a CDN or on shared hosting, port 22 can belong to the provider.

## Validation (Gate L)

Seven `ss-*` lab targets (`test_corpus/nginx/ss.conf`, `test_corpus/ss/`): four positive, three negative. Five run
real OpenSSH (8.6 and 10.3); `ss-v1` is a stand-in, because version 1 can no longer be built. Every other lab target
has no SSH server. Independent oracle (CI header-truth): `test_corpus/oracles/ssh` uses ssh-audit, a separate SSH
client with its own verdicts; `compare.py` fails unless its keys equal the manifests'.
Scorecard: `docs/accuracy/ssh_config.md`.
