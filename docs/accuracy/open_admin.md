# `open_admin` accuracy

Lab source revision `bd0eb6cf1fa5`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 10 | 0 | 0 | 0 | 0 | 147 | 137 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `db_admin_exposed` | 2 | 0 | 0 |
| `infra_console_exposed` | 4 | 0 | 0 |
| `metrics_exposed` | 3 | 0 | 0 |
| `server_status_exposed` | 1 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (10)

- `airflow` / `infra_console_exposed` at `http://airflow.lab.test:8080/health`: Airflow's /health document (metadatabase + scheduler with its heartbeat) answers: the Airflow web server is reachable.
- `ef-serverinfo` / `server_status_exposed` at `https://ef-serverinfo.lab.test/server-info`: ef-init.sh serves an Apache mod_info HTML page at /server-info; open_admin confirms the 'Apache Server Information' marker.
- `grafana` / `metrics_exposed` at `http://grafana.lab.test:3000/metrics`: /metrics serves Grafana's Prometheus metrics (text/plain, "# HELP"/"# TYPE") without authentication, Grafana's default. Missing from this manifest at first; the lab run surfaced it and curl confirmed it (2026-11-21).
- `juice-shop` / `metrics_exposed` at `http://juice-shop.lab.test:3000/metrics`: /metrics serves Prometheus metrics without authentication (documented challenge).
- `jupyter-open` / `metrics_exposed` at `http://jupyter-open.lab.test:8888/metrics`: /metrics serves jupyter_server's Prometheus metrics (HTTP 200, "Content-Type: text/plain; version=1.0.0; charset=utf-8", "# HELP"/"# TYPE" lines) without authentication: the PrometheusMetricsHandler needs a login only while auth is on (ServerApp.authenticate_prometheus), and this target runs with an empty token and no password. curl, local run of the image's exact versions (jupyter_server 2.21.1, jupyterlab 4.6.6, prometheus_client 0.26.0, tornado 6.6.2: docker-stacks build manifest base-notebook e5bcd4a39625, 2026-12-03) with the same flags, 2026-12-05; the default token setup (jupyter-token) answers 403 there.
- `mongo-express` / `db_admin_exposed` at `http://mongo-express.lab.test:8081/`: The mongo-express home page (Home - Mongo Express, window.ME_SETTINGS) answers at / without a login.
- `phpmyadmin` / `db_admin_exposed` at `http://phpmyadmin.lab.test/`: phpMyAdmin's login is reachable from the network at /.
- `portainer` / `infra_console_exposed` at `http://portainer.lab.test:9000/api/status`: Portainer's public status document (Version + InstanceID) answers at /api/system/status.
- `rabbitmq` / `infra_console_exposed` at `http://rabbitmq.lab.test:15672/`: The RabbitMQ management UI (title RabbitMQ Management, js/oidc-oauth/bootstrap.js) answers at /.
- `spark` / `infra_console_exposed` at `http://spark.lab.test:8080/json/`: The Spark master's state document (spark:// URL, workers, cores, apps) answers at /json/.

