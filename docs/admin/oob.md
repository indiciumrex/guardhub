# OOB collaborator (SSRF)

Blind SSRF is confirmed only out of band: GuardHub hands a target a URL that is unique to one
probe and checks whether the target's server fetched it (ADR-0008 §6). The lab uses `laboob`.
Production uses `oobd` (`apps/scanner/cmd/oobd`) on a host the founder controls.

## Shape

| Part | Where | What it does |
|---|---|---|
| Probe URLs | `http://oob.sunizeka.net/<scan>-<token>` | Path-based: one A record for `oob.sunizeka.net` pointing at the collaborator host, no wildcard DNS. Each probe gets its own path: 32 hex of the scan id, then 24 hex of a random token (57 characters). The listener records the first path segment as the id (the host is always `oob.sunizeka.net`); `<id>.oob.sunizeka.net` is still understood should a wildcard record ever exist. |
| Probe listener | `guardhub-oob:8080`, behind the host's nginx | Every request gets an empty `204`, with no content, no redirect and nothing reflected. A hit is recorded for `<id>` with source IP, time, method and path. The body, headers and query string are never kept. |
| Query API | `https://oob.sunizeka.net/v1/interactions/<id>` | Needs `Authorization: Bearer <secret>`. Returns `{"id","hits","first_seen"}` and `401` without the secret. Let's Encrypt certificate, renewed by the host's certbot. |
| Retention | in memory | Ids are kept for 24 hours, at most 100 000. The JSON-lines log goes to the container log (10 MB × 5). |

DNS-only interactions (a target that resolves the name but cannot make an HTTP request) are not
recorded. They would need `oob.sunizeka.net` delegated (NS) to the collaborator host. That is
a DNS change and the founder's decision.

## Secret

The secret is one random 32-byte hex string. It exists in two files and never in the repository:

- collaborator host: `/etc/guardhub-oob/secret` (0400, uid 65532), mounted read-only into `guardhub-oob`;
- GuardHub host: `/opt/guardhub/shared/oob/secret` (0400, uid 65532), mounted read-only into the
  scanner only. api and api-worker never see it and keep no internet access.

`install.sh` generates the secret when it is missing. It is copied host to host through a pipe
and never printed. To rotate it, replace both files, then restart `guardhub-oob` and redeploy
the scanner.

## Scanner settings (GuardHub `.env`)

```
SCANNER_ACTIVE_OOB_URL=https://oob.sunizeka.net
SCANNER_ACTIVE_OOB_DOMAIN=oob.sunizeka.net
SCANNER_ACTIVE_OOB_SECRET_FILE=/run/guardhub-oob/secret
```

With all three set, the scanner reports `active_oob: true`. SSRF then becomes available on owner
and trusted targets, provided the `active_ssrf` module is switched on. Customer sites need their
own separate go (`CUSTOMER_ACTIVE_SSRF_GO`). If any of the three is missing or the secret file
cannot be read, the scanner refuses to start, so a half-configured collaborator never goes live.

## Install or update (collaborator host)

```
git archive <sha> | ssh root@<host> 'rm -rf /root/guardhub-oob-src && mkdir -p /root/guardhub-oob-src && tar -x -C /root/guardhub-oob-src'
ssh root@<host> 'bash /root/guardhub-oob-src/ops/oob/install.sh <sha>'
```

`install.sh` only adds things: one container, one nginx site file and one certificate. Its
upstreams resolve at request time, so nginx keeps running even without the container. The
script runs `nginx -t` before every reload and restores the previous file if the check fails.
It changes no firewall rule: the host already allows only 22, 80 and 443.

## Checks

- `curl -si http://oob.sunizeka.net/anything-1234` returns `204` with no body and no `Location`.
- `curl -s https://oob.sunizeka.net/v1/interactions/anything-1234` returns `401`.
- With the secret, the same query returns `hits >= 1` after the probe above.

CD gate E-oob runs these on every deploy. The `401` check, and that api/api-worker hold no
secret and reach no collaborator, are blocking. If the probe or the query with the secret fails,
the deploy goes on: CD switches `active_ssrf` off and raises the `oob_unreachable` alert. It is
switched back on by hand only (ops/runbooks/production.md §5).

## Gate M with the real collaborator

`test_corpus/active/run_realoob.sh` re-measures Gate M through oobd itself (production client,
per-probe name `<scan>-<token>.oob.sunizeka.net` at the time, HTTPS query with the secret). Run on 2026-11-29 at
lab revision `a7a06a2cfd7c` over every av-* site and DVWA: `active_ssrf` 10 TP, 0 FP, 0 FN
(precision and recall 100%), and the other five modules are unchanged at 0 FP. oobd logged
exactly 10 `gatem…` interactions, one per true positive. Re-measured path-based (`http://oob.sunizeka.net/<scan>-<token>`) on 2026-12-01 at lab
revision `a10db6076c3a`: `active_ssrf` 10 TP, 0 FP, 0 FN again, the other five modules 0 FP and
0 FN, and oobd logged exactly 10 `gatem…` interactions. Scorecards (latest run):
[`docs/accuracy-active-oob/`](../accuracy-active-oob/README.md).

Only HTTP callbacks are recorded. Logging DNS lookups would need `oob.sunizeka.net` delegated
(NS) to the collaborator host; that is a DNS change and is not made, since the measured recall
does not need it.

## Why path-based (2026-12-01)

Until 2026-11-30 each probe had its own host name under a wildcard record (`*.oob.sunizeka.net`)
and the query API lived on `q.oob.sunizeka.net`. The DNS provider did not serve the wildcard
reliably (the zone was republished without it twice), which made every SSRF probe a silent miss
and the CD gate E-oob red. Probes and the query API now share the one name `oob.sunizeka.net`,
which only needs a plain A record. Detection is the same: an HTTP callback carrying a unique,
unguessable id. DNS-only interactions were out of scope before and still are. The old
`q.oob.sunizeka.net` certificate is no longer used by nginx.
