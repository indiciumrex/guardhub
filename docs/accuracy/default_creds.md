# `default_creds` accuracy

Lab source revision `bd0eb6cf1fa5`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 66.7% | 4 | 0 | 0 | 2 | 0 | 147 | 142 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `default_login_product` | 2 | 0 | 1 |
| `installer_exposed` | 2 | 0 | 1 |

## False positives (0)

None.

## False negatives (2)

- `dvwa` / `default_login_product` (outside the declared scope): /login.php is DVWA's login, whose documented default account is admin/password.
- `dvwa` / `installer_exposed` (outside the declared scope): /setup.php ('Database Setup', 'Create / Reset Database') is reachable without logging in.

## True positives (4)

- `drupal` / `installer_exposed` at `http://drupal.lab.test/core/install.php`: /core/install.php shows Drupal's web installer.
- `grafana` / `default_login_product` at `http://grafana.lab.test:3000/login`: Grafana login with the documented default admin/admin account, never changed.
- `rabbitmq` / `default_login_product` at `http://rabbitmq.lab.test:15672/`: The management login at / is RabbitMQ's, and this image ships its documented default account: rabbit's app env default_user/default_pass = guest/guest with the administrator tag (deps/rabbit/Makefile, v4.3.8), and the official image's /etc/rabbitmq/conf.d/10-defaults.conf sets loopback_users.guest = false ("allow access to the guest user from anywhere on the network", docker-library/rabbitmq 4.3/ubuntu), so guest/guest works from the network. The lab sets no RABBITMQ_DEFAULT_USER/PASS. Not logged in to check (passive lab); source-level evidence.
- `wordpress` / `installer_exposed` at `http://wordpress.lab.test/wp-admin/install.php`: /wp-admin/install.php shows the WordPress install form.

