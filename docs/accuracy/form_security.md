# `form_security` accuracy

Lab source revision `b74cb4186399`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 12 | 0 | 0 | 0 | 0 | 222 | 210 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `form_action_insecure` | 2 | 0 | 0 |
| `password_in_url` | 2 | 0 | 0 |
| `password_sent_unencrypted` | 8 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (12)

- `airflow` / `password_sent_unencrypted` at `http://airflow.lab.test:8080/login/`: Forms oracle (Chromium, CI run 50539304092, 2026-12-19): the login form posts the password over http://, as the app is served here.
- `dvwa` / `password_sent_unencrypted` at `http://dvwa.lab.test/login.php`: Forms oracle (Chromium, CI run 50539304092, 2026-12-19): the login form posts the password over http://, as the app is served here.
- `fs-base` / `form_action_insecure` at `https://fs-base.lab.test/`: <base href> turns the relative action into http://fs-sink.lab.test/news.
- `fs-default` / `password_in_url` at `https://fs-default.lab.test/`: No method and no script: the browser submits by GET.
- `fs-get` / `password_in_url` at `https://fs-get.lab.test/`: method="get": the password becomes part of the address.
- `fs-login` / `password_sent_unencrypted` at `https://fs-login.lab.test/account/login`: The form on the linked login page posts the password to http://fs-sink.lab.test/in.
- `fs-news` / `form_action_insecure` at `https://fs-news.lab.test/`: The newsletter form posts to http://fs-sink.lab.test/news.
- `fs-post` / `password_sent_unencrypted` at `https://fs-post.lab.test/`: The form posts the password to http://fs-sink.lab.test/in.
- `jupyter-pw` / `password_sent_unencrypted` at `http://jupyter-pw.lab.test:8888/login`: Forms oracle (Chromium, CI run 50539304092, 2026-12-19): the login form posts the password over http://, as the app is served here.
- `jupyter-token` / `password_sent_unencrypted` at `http://jupyter-token.lab.test:8888/login`: Forms oracle (Chromium, CI run 50539304092, 2026-12-19): the login form posts the password over http://, as the app is served here.
- `phpmyadmin` / `password_sent_unencrypted` at `http://phpmyadmin.lab.test/`: Forms oracle (Chromium, CI run 50539304092, 2026-12-19): the login form posts the password over http://, as the app is served here.
- `wordpress` / `password_sent_unencrypted` at `http://wordpress.lab.test/wp-admin/install.php`: Forms oracle (Chromium, CI run 50539304092, 2026-12-19): the installer form posts the new administrator password over http://, as the app is served here.

