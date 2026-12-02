# `cookie_depth` accuracy

Lab source revision `d6f79a0ff144`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 7 | 0 | 0 | 0 | 0 | 128 | 121 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `cookie_domain_too_broad` | 2 | 0 | 0 |
| `cookie_prefix_invalid` | 3 | 0 | 0 |
| `cookie_samesite_invalid` | 1 | 0 | 0 |
| `cookie_samesite_none_insecure` | 1 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (7)

- `ck-domain` / `cookie_domain_too_broad` at `https://ck-domain.lab.test/#set-cookie=sid`: Header oracle (tough-cookie 5.1.2, lab run 2026-11-23): stored sid with domain=lab.test hostOnly=false (sent to every lab.test subdomain).
- `ck-domainself` / `cookie_domain_too_broad` at `https://ck-domainself.lab.test/#set-cookie=connect.sid`: Header oracle (tough-cookie 5.1.2, lab run 2026-11-23): stored connect.sid with domain=ck-domainself.lab.test hostOnly=false (sent to its subdomains too).
- `ck-hostdomain` / `cookie_prefix_invalid` at `https://ck-hostdomain.lab.test/#set-cookie=__Host-sid`: Header oracle (tough-cookie 5.1.2, lab run 2026-11-23): refused __Host-sid: Cookie has __Host prefix but either Secure or HostOnly attribute is not set or Path is not '/' (Domain attribute set).
- `ck-hostpath` / `cookie_prefix_invalid` at `https://ck-hostpath.lab.test/#set-cookie=__Host-sid`: Header oracle (tough-cookie 5.1.2, lab run 2026-11-23): refused __Host-sid: Cookie has __Host prefix but either Secure or HostOnly attribute is not set or Path is not '/' (Path=/app).
- `ck-samesite-bad` / `cookie_samesite_invalid` at `https://ck-samesite-bad.lab.test/#set-cookie=sid`: Header oracle (raw Set-Cookie attributes): sid sets SameSite=Strictt, which is not one of Strict/Lax/None, so browsers ignore it and fall back to Lax.
- `ck-samesite-none` / `cookie_samesite_none_insecure` at `https://ck-samesite-none.lab.test/#set-cookie=sessionid`: Header oracle (tough-cookie 5.1.2 + raw Set-Cookie attributes): sessionid has SameSite=None without Secure, which browsers reject (RFC 6265bis §5.5), so the cookie is never stored.
- `ck-secure` / `cookie_prefix_invalid` at `https://ck-secure.lab.test/#set-cookie=__Secure-sid`: Header oracle (tough-cookie 5.1.2, lab run 2026-11-23): refused __Secure-sid: Cookie has __Secure prefix but Secure attribute is not set.

