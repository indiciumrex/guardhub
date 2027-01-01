# `ssh_config` accuracy

Lab source revision `1071d20f58f4`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 7 | 0 | 0 | 0 | 0 | 345 | 340 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `ssh_protocol_1_enabled` | 1 | 0 | 0 |
| `ssh_terrapin_vulnerable` | 3 | 0 | 0 |
| `ssh_weak_algorithms` | 2 | 0 | 0 |
| `ssh_weak_host_key` | 1 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (7)

- `ss-legacy` / `ssh_terrapin_vulnerable` at `ss-legacy.lab.test:22`: offers CBC ciphers and an encrypt-then-MAC without strict key exchange (ssh-audit: CVE-2023-48795).
- `ss-legacy` / `ssh_weak_algorithms` at `ss-legacy.lab.test:22`: accepts diffie-hellman-group1-sha1, 3des-cbc and hmac-md5, which ssh-audit fails.
- `ss-old` / `ssh_terrapin_vulnerable` at `ss-old.lab.test:22`: offers chacha20-poly1305@openssh.com without strict key exchange (ssh-audit: CVE-2023-48795).
- `ss-rsa1k` / `ssh_terrapin_vulnerable` at `ss-rsa1k.lab.test:22`: OpenSSH 8.6 defaults: ChaCha20-Poly1305 without strict key exchange, as on ss-old.
- `ss-rsa1k` / `ssh_weak_host_key` at `ss-rsa1k.lab.test:22`: signs with a 1024-bit RSA host key, which ssh-audit fails.
- `ss-v1` / `ssh_protocol_1_enabled` at `ss-v1.lab.test:22`: its name line says protocol 1.99, which means versions 2 and 1 (RFC 4253 section 5.1).
- `ss-weak` / `ssh_weak_algorithms` at `ss-weak.lab.test:22`: accepts two SHA-1 key exchanges, 3des-cbc and hmac-md5, which ssh-audit fails; it has the Terrapin fix.

