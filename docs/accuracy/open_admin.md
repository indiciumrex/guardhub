# `open_admin` accuracy

Lab source revision `4e1ea7560b0e`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 95.3% | 41 | 0 | 0 | 2 | 0 | 343 | 310 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `admin_login_exposed` | 1 | 0 | 0 |
| `db_admin_exposed` | 6 | 0 | 0 |
| `debug_endpoint_exposed` | 2 | 0 | 0 |
| `default_login_product` | 3 | 0 | 1 |
| `infra_console_exposed` | 12 | 0 | 0 |
| `installer_exposed` | 2 | 0 | 1 |
| `jupyter_login_exposed` | 2 | 0 | 0 |
| `jupyter_open` | 1 | 0 | 0 |
| `metrics_exposed` | 5 | 0 | 0 |
| `monitoring_console_exposed` | 4 | 0 | 0 |
| `server_status_exposed` | 3 | 0 | 0 |

## False positives (0)

None.

## False negatives (2)

- `dvwa` / `default_login_product` (outside the declared scope): /login.php is DVWA's login, whose documented default account is admin/password.
- `dvwa` / `installer_exposed` (outside the declared scope): /setup.php ('Database Setup', 'Create / Reset Database') is reachable without logging in.

## True positives (41)

- `airflow` / `infra_console_exposed` at `http://airflow.lab.test:8080/health`: Airflow's /health document (metadatabase + scheduler with its heartbeat) answers: the Airflow web server is reachable.
- `drupal` / `installer_exposed` at `http://drupal.lab.test/core/install.php`: /core/install.php shows Drupal's web installer.
- `ef-serverinfo` / `server_status_exposed` at `https://ef-serverinfo.lab.test/server-info`: ef-init.sh serves an Apache mod_info HTML page at /server-info; open_admin confirms the 'Apache Server Information' marker.
- `grafana` / `default_login_product` at `http://grafana.lab.test:3000/login`: Grafana login with the documented default admin/admin account, never changed.
- `grafana` / `metrics_exposed` at `http://grafana.lab.test:3000/metrics`: /metrics serves Grafana's Prometheus metrics (text/plain, "# HELP"/"# TYPE") without authentication, Grafana's default. Missing from this manifest at first; the lab run surfaced it and curl confirmed it (2026-11-21).
- `grafana` / `monitoring_console_exposed` at `http://grafana.lab.test:3000/`: / redirects to /login: the Grafana shell (window.grafanaBootData + id=reactRoot); /api/health answers too.
- `juice-shop` / `metrics_exposed` at `http://juice-shop.lab.test:3000/metrics`: /metrics serves Prometheus metrics without authentication (documented challenge).
- `jupyter-open` / `jupyter_open` at `http://jupyter-open.lab.test:8888/api/kernelspecs`: JupyterLab with an empty token and no password: /api/kernelspecs (authenticated by default) answers 200 with the kernelspec document, so anyone can start a kernel.
- `jupyter-open` / `metrics_exposed` at `http://jupyter-open.lab.test:8888/metrics`: /metrics serves jupyter_server's Prometheus metrics (HTTP 200, "Content-Type: text/plain; version=1.0.0; charset=utf-8", "# HELP"/"# TYPE" lines) without authentication: the PrometheusMetricsHandler needs a login only while auth is on (ServerApp.authenticate_prometheus), and this target runs with an empty token and no password. curl, local run of the image's exact versions (jupyter_server 2.21.1, jupyterlab 4.6.6, prometheus_client 0.26.0, tornado 6.6.2: docker-stacks build manifest base-notebook e5bcd4a39625, 2026-12-03) with the same flags, 2026-12-05; the default token setup (jupyter-token) answers 403 there.
- `jupyter-pw` / `jupyter_login_exposed` at `http://jupyter-pw.lab.test:8888/login`: Password set, token off (docker-compose.lab.yml): /api/kernelspecs answers 403 without a login, and the Jupyter login page answers at /login.
- `jupyter-token` / `jupyter_login_exposed` at `http://jupyter-token.lab.test:8888/login`: The default setup (a random token): /api/kernelspecs answers 403, and the Jupyter login page answers at /login.
- `mongo-express` / `db_admin_exposed` at `http://mongo-express.lab.test:8081/`: The mongo-express home page (Home - Mongo Express, window.ME_SETTINGS) answers at / without a login.
- `oa-adminer` / `admin_login_exposed` at `http://oa-adminer.lab.test:8080/admin`: Admin oracle (html.parser, same run): /admin answers Adminer's login page with a password input (the image's PHP built-in server sends every path to Adminer, with a fresh CSP nonce per answer, so it never equals the soft-404 probe).
- `oa-adminer` / `db_admin_exposed` at `http://oa-adminer.lab.test:8080/adminer.php`: Adminer's login page (auth[driver] + adminer.org) answers.
- `oa-consul` / `infra_console_exposed` at `http://oa-consul.lab.test:8500/`: / redirects to /ui/: the Consul UI (Consul by HashiCorp + data-consul-ui-config).
- `oa-flink` / `infra_console_exposed` at `http://oa-flink.lab.test:8081/`: The Flink web dashboard (title + <flink-root>) answers at /.
- `oa-httpd` / `server_status_exposed` at `http://oa-httpd.lab.test/server-status`: /server-status answers with Apache Server Status for ... without authentication.
- `oa-jaeger` / `monitoring_console_exposed` at `http://oa-jaeger.lab.test:16686/`: The Jaeger UI shell (jaeger-ui-root + getJaegerVersion) answers at /.
- `oa-jenkins` / `infra_console_exposed` at `http://oa-jenkins.lab.test:8080/`: The Jenkins dashboard (X-Jenkins + body id=jenkins + hudson-behavior.js) answers at / without a login.
- `oa-kafkaui` / `debug_endpoint_exposed` at `http://oa-kafkaui.lab.test:8080/actuator`: Admin oracle (JSON, same run): /actuator answers Spring Boot's _links document (self -> /actuator) without a login; Kafbat UI exposes its actuator by default.
- `oa-kafkaui` / `infra_console_exposed` at `http://oa-kafkaui.lab.test:8080/`: The Kafbat UI shell (title + window.__assetsPathBuilder) answers at /.
- `oa-mailpit` / `debug_endpoint_exposed` at `http://oa-mailpit.lab.test:8025/`: The Mailpit web UI (title + data-webroot + dist/app.js) answers at /.
- `oa-nginxstatus` / `server_status_exposed` at `http://oa-nginxstatus.lab.test/nginx_status`: /nginx_status answers with nginx's stub_status counters.
- `oa-nodered` / `infra_console_exposed` at `http://oa-nodered.lab.test:1880/`: The Node-RED editor (red-ui-editor + red/main.min.js) answers at /.
- `oa-nomad` / `infra_console_exposed` at `http://oa-nomad.lab.test:4646/`: / redirects to /ui/: the Nomad UI (title + /ui/assets/nomad-ui).
- `oa-pgadmin` / `db_admin_exposed` at `http://oa-pgadmin.lab.test/`: / redirects to /login: the pgAdmin 4 login page (title + window.renderSecurityPage).
- `oa-prometheus` / `metrics_exposed` at `http://oa-prometheus.lab.test:9090/metrics`: /metrics serves Prometheus's own metrics (text exposition format) without authentication.
- `oa-prometheus` / `monitoring_console_exposed` at `http://oa-prometheus.lab.test:9090/`: The Prometheus UI (GLOBAL_AGENT_MODE + GLOBAL_CONSOLES_LINK) answers at / -> /query; /api/v1/status/buildinfo answers too.
- `oa-pushgateway` / `metrics_exposed` at `http://oa-pushgateway.lab.test:9091/metrics`: /metrics serves the Pushgateway's own metrics without authentication.
- `oa-pushgateway` / `monitoring_console_exposed` at `http://oa-pushgateway.lab.test:9091/`: The Pushgateway status page (title + pushgateway.switchToMetrics()) answers at /.
- `oa-rediscommander` / `db_admin_exposed` at `http://oa-rediscommander.lab.test:8081/`: The Redis Commander UI (title + redis-commander-url-prefix meta) answers at /.
- `oa-solr` / `db_admin_exposed` at `http://oa-solr.lab.test:8983/`: / redirects to /solr/: the Solr admin UI (ng-app=solrAdminApp + Solr Admin title).
- `oa-tomcat` / `default_login_product` at `http://oa-tomcat.lab.test:8080/manager/html`: The Tomcat Manager login (401, Basic realm 'Tomcat Manager Application', confirmed by the admin oracle) is a product with well-known default accounts; default_creds names the product and never tries a password.
- `oa-tomcat` / `infra_console_exposed` at `http://oa-tomcat.lab.test:8080/manager/html`: /manager/html asks for the manager's login: 401 with Basic realm 'Tomcat Manager Application'.
- `oa-traefik` / `infra_console_exposed` at `http://oa-traefik.lab.test:8080/`: / redirects to /dashboard/: the Traefik dashboard (Traefik Proxy title + window.APIUrl).
- `phpmyadmin` / `db_admin_exposed` at `http://phpmyadmin.lab.test/`: phpMyAdmin's login is reachable from the network at /.
- `portainer` / `infra_console_exposed` at `http://portainer.lab.test:9000/api/status`: Portainer's public status document (Version + InstanceID) answers at /api/system/status.
- `rabbitmq` / `default_login_product` at `http://rabbitmq.lab.test:15672/`: The management login at / is RabbitMQ's, and this image ships its documented default account: rabbit's app env default_user/default_pass = guest/guest with the administrator tag (deps/rabbit/Makefile, v4.3.8), and the official image's /etc/rabbitmq/conf.d/10-defaults.conf sets loopback_users.guest = false ("allow access to the guest user from anywhere on the network", docker-library/rabbitmq 4.3/ubuntu), so guest/guest works from the network. The lab sets no RABBITMQ_DEFAULT_USER/PASS. Not logged in to check (passive lab); source-level evidence.
- `rabbitmq` / `infra_console_exposed` at `http://rabbitmq.lab.test:15672/`: The RabbitMQ management UI (title RabbitMQ Management, js/oidc-oauth/bootstrap.js) answers at /.
- `spark` / `infra_console_exposed` at `http://spark.lab.test:8080/json/`: The Spark master's state document (spark:// URL, workers, cores, apps) answers at /json/.
- `wordpress` / `installer_exposed` at `http://wordpress.lab.test/wp-admin/install.php`: /wp-admin/install.php shows the WordPress install form.

