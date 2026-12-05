# `compute_console` accuracy

Lab source revision `79bd862675df`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 3 | 0 | 0 | 0 | 0 | 137 | 134 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `jupyter_login_exposed` | 2 | 0 | 0 |
| `jupyter_open` | 1 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (3)

- `jupyter-open` / `jupyter_open` at `http://jupyter-open.lab.test:8888/api/kernelspecs`: JupyterLab with an empty token and no password: /api/kernelspecs (authenticated by default) answers 200 with the kernelspec document, so anyone can start a kernel.
- `jupyter-pw` / `jupyter_login_exposed` at `http://jupyter-pw.lab.test:8888/login`: Password set, token off (docker-compose.lab.yml): /api/kernelspecs answers 403 without a login, and the Jupyter login page answers at /login.
- `jupyter-token` / `jupyter_login_exposed` at `http://jupyter-token.lab.test:8888/login`: The default setup (a random token): /api/kernelspecs answers 403, and the Jupyter login page answers at /login.

