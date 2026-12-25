# `default_creds` accuracy

Lab source revision `8e31b35857b3`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 71.4% | 5 | 0 | 0 | 2 | 0 | 307 | 301 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `default_login_product` | 3 | 0 | 1 |
| `installer_exposed` | 2 | 0 | 1 |

## False positives (0)

None.

## False negatives (2)

- `dvwa` / `default_login_product` (outside the declared scope): /login.php is DVWA's login, whose documented default account is admin/password.
- `dvwa` / `installer_exposed` (outside the declared scope): /setup.php ('Database Setup', 'Create / Reset Database') is reachable without logging in.

## True positives (5)

- `drupal` / `installer_exposed` at `http://drupal.lab.test/core/install.php`: /core/install.php shows Drupal's web installer.
- `grafana` / `default_login_product` at `http://grafana.lab.test:3000/login`: Grafana login with the documented default admin/admin account, never changed.
- `oa-tomcat` / `default_login_product` at `http://oa-tomcat.lab.test:8080/manager/html`: The Tomcat Manager login (401, Basic realm 'Tomcat Manager Application', confirmed by the admin oracle) is a product with well-known default accounts; default_creds names the product and never tries a password.
- `rabbitmq` / `default_login_product` at `http://rabbitmq.lab.test:15672/`: The management login at / is RabbitMQ's, and this image ships its documented default account: rabbit's app env default_user/default_pass = guest/guest with the administrator tag (deps/rabbit/Makefile, v4.3.8), and the official image's /etc/rabbitmq/conf.d/10-defaults.conf sets loopback_users.guest = false ("allow access to the guest user from anywhere on the network", docker-library/rabbitmq 4.3/ubuntu), so guest/guest works from the network. The lab sets no RABBITMQ_DEFAULT_USER/PASS. Not logged in to check (passive lab); source-level evidence.
- `wordpress` / `installer_exposed` at `http://wordpress.lab.test/wp-admin/install.php`: /wp-admin/install.php shows the WordPress install form.

