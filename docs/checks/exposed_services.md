# Check `exposed_services` — databases and Docker that answer anyone

- **Code:** `apps/scanner/internal/checks/exposed_services.go`, messages in `apps/scanner/internal/probe/service.go` · tests: `exposed_services_test.go`
- **i18n:** `checks.json` → `exposed_services` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0057, starter plan). It connects to ports other than the site's own, so it runs **only on a site whose ownership is verified**: it is not on the observe-only list, and there is no other path without proof (ADR-0001, ADR-0003)

## What it detects

| Finding key | Severity | Port | Reported when |
|---|---|---|---|
| `docker_api_open` | critical | 2375 | `GET /version` returns the Engine API's version document |
| `redis_open` | critical | 6379 | `PING` is answered `+PONG` |
| `mongodb_open` | critical | 27017 | `listDatabases` is answered `ok: 1` with a list |
| `elasticsearch_open` | critical | 9200 | `GET /` returns the Elasticsearch or OpenSearch root document |
| `memcached_open` | high | 11211 | `version` is answered `VERSION <number>` |

Each question is one the product refuses when a login is required, so the answer itself is the proof.

## How it works (read only)

One TCP connection per port, one fixed message, the first answer (at most 64 KiB, 4 seconds), close. At
most 5 operations of the scan's budget, no retries, the same rate limit and address guard as every other
probe. The ports and messages are constants in `probe/service.go`; no caller can send anything else.

- Proven by tests: `TestExposedServicesMessages` compares every byte each service receives, refused and
  open; `apps/api/tests/integration/test_exposed_services_ownership.py` tries every way to start a site
  scan without an ownership proof and finds nothing queued.
- No login is tried, nothing is written, no stored data is asked for.
- The MongoDB question carries a filter that matches no database, so not even their names are returned.
- The evidence holds the host and port, the question, and the product's version.

## Not reported (false-positive discipline)

- a login prompt or refusal (`-NOAUTH`, `-DENIED`, code 13, 401, 403), TLS-only ports, closed or silent ports;
- another protocol or a web page on one of these ports, even one quoting the products' answers;
- a site that itself runs on one of these ports: `open_admin` judges it (`db_admin_exposed`), so nothing is reported twice.

## Outside the declared scope

- **etcd:** `/version` answers even with authentication on; telling the two apart needs a POST, which the scanner does not send.
- **Kubelet:** the endpoints that prove anonymous access return pod details, which can hold secrets.
- Other ports, services behind TLS, default or weak passwords, UDP, MongoDB before 3.6.

## Validation (Gate L)

The `xs-*` lab targets (`test_corpus/nginx/xs.conf`) run the real products next to a hardened site; every
other lab target is a negative. Independent oracle (CI header-truth): `test_corpus/oracles/services`
reads from each port anonymously with the product's own client library (redis-py, PyMongo, pymemcache,
docker-py); `compare.py` fails unless its keys equal the manifests'. OpenSearch is covered by unit tests
only. Scorecard: `docs/accuracy/exposed_services.md`.
