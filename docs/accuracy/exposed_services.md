# `exposed_services` accuracy

Lab source revision `50e101685d12`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 9 | 0 | 0 | 0 | 0 | 283 | 275 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `cassandra_open` | 1 | 0 | 0 |
| `couchdb_open` | 1 | 0 | 0 |
| `docker_api_open` | 1 | 0 | 0 |
| `docker_registry_open` | 1 | 0 | 0 |
| `elasticsearch_open` | 1 | 0 | 0 |
| `memcached_open` | 1 | 0 | 0 |
| `mongodb_open` | 1 | 0 | 0 |
| `redis_open` | 2 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (9)

- `xs-cass` / `cassandra_open` at `xs-cass.lab.test:9042`: Cassandra's default authenticator lets anyone in.
- `xs-couch` / `couchdb_open` at `xs-couch.lab.test:5984`: Until an administrator is created, CouchDB 2 makes every caller _admin.
- `xs-docker` / `docker_api_open` at `xs-docker.lab.test:2375`: port 2375 serves podman system service's answers without a login, like dockerd on a TCP port.
- `xs-mongo` / `mongodb_open` at `xs-mongo.lab.test:27017`: Without MONGO_INITDB_ROOT_* the official image runs with access control off.
- `xs-multi` / `memcached_open` at `xs-multi.lab.test:11211`: Memcached has no login by default.
- `xs-multi` / `redis_open` at `xs-multi.lab.test:6379`: The official image runs Redis without a password and with protected mode off.
- `xs-redis` / `redis_open` at `xs-redis.lab.test:6379`: The official image runs Redis without a password and with protected mode off.
- `xs-registry` / `docker_registry_open` at `xs-registry.lab.test:5000`: The registry image asks no login unless auth is configured.
- `xs-search` / `elasticsearch_open` at `xs-search.lab.test:9200`: Security is off: GET / and every index answer anyone.

