# `tls_config` accuracy

Lab source revision `0da2420b2282`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 16 | 0 | 0 | 0 | 0 | 343 | 333 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `cert_weak_key` | 1 | 0 | 0 |
| `chain_incomplete` | 1 | 0 | 0 |
| `no_forward_secrecy` | 1 | 0 | 0 |
| `sslv3_supported` | 1 | 0 | 0 |
| `tls13_unsupported` | 7 | 0 | 0 |
| `tls_compression_enabled` | 1 | 0 | 0 |
| `weak_cipher_3des` | 1 | 0 | 0 |
| `weak_cipher_insecure` | 2 | 0 | 0 |
| `weak_dh_params` | 1 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (16)

- `tls-3des` / `tls13_unsupported` at `tls-3des.lab.test:443`: Served with MaxVersion TLS 1.2.
- `tls-3des` / `weak_cipher_3des` at `tls-3des.lab.test:443`: labtls verify (full crypto/tls handshake): accepted TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA.
- `tls-comp` / `tls13_unsupported` at `tls-comp.lab.test:443`: OpenSSL 1.0.2 has no TLS 1.3 (testssl: TLS1_3 not offered).
- `tls-comp` / `tls_compression_enabled` at `tls-comp.lab.test:443`: openssl 1.0.2u s_client: Compression: 1 (zlib compression) (testssl: CRIME_TLS VULNERABLE).
- `tls-dh1024` / `tls13_unsupported` at `tls-dh1024.lab.test:443`: OpenSSL 1.0.2 has no TLS 1.3 (testssl: TLS1_3 not offered).
- `tls-dh1024` / `weak_dh_params` at `tls-dh1024.lab.test:443`: ssl_dhparam 1024 bits; openssl 1.0.2u s_client -cipher DHE-RSA-AES128-GCM-SHA256: Server Temp Key: DH, 1024 bits (testssl: DH_groups MEDIUM).
- `tls-dh2048` / `tls13_unsupported` at `tls-dh2048.lab.test:443`: OpenSSL 1.0.2 has no TLS 1.3 (testssl: TLS1_3 not offered).
- `tls-nochain` / `chain_incomplete` at `tls-nochain.lab.test:443`: Only the leaf is served (openssl: 1 certificate, 'unable to verify the first certificate'); it names its issuer's AIA URL.
- `tls-nopfs` / `no_forward_secrecy` at `tls-nopfs.lab.test:443`: openssl: -cipher ECDHE:DHE refused, kRSA accepted (AES256-GCM-SHA384).
- `tls-nopfs` / `tls13_unsupported` at `tls-nopfs.lab.test:443`: openssl -tls1_3: refused (ssl_protocols TLSv1.2).
- `tls-rc4` / `tls13_unsupported` at `tls-rc4.lab.test:443`: Served with MaxVersion TLS 1.2.
- `tls-rc4` / `weak_cipher_insecure` at `tls-rc4.lab.test:443`: labtls verify (full crypto/tls handshake): accepted TLS_RSA_WITH_RC4_128_SHA (RC4, RFC 7465).
- `tls-rsa1024` / `cert_weak_key` at `tls-rsa1024.lab.test:443`: openssl x509: 'Public-Key: (1024 bit)'.
- `tls-ssl3` / `sslv3_supported` at `tls-ssl3.lab.test:443`: ssl_protocols SSLv3 TLSv1.2; openssl 1.0.2u s_client -ssl3: Protocol SSLv3, ECDHE-RSA-AES128-SHA (testssl: SSLv3 offered).
- `tls-ssl3` / `tls13_unsupported` at `tls-ssl3.lab.test:443`: OpenSSL 1.0.2 has no TLS 1.3 (testssl: TLS1_3 not offered).
- `tls-weak` / `weak_cipher_insecure` at `tls-weak.lab.test:443`: openssl -cipher eNULL:aNULL: accepted ECDHE-ECDSA-NULL-SHA (no encryption).

