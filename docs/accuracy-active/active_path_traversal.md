# `active_path_traversal` accuracy

Lab source revision `125f9fb01b3b`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 3 | 0 | 0 | 0 | 0 | 28 | 26 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `path_traversal` | 3 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (3)

- `av-lfi` / `path_traversal` at `http://av-lfi.lab.test/download?file`: file is joined to /var/www/files and read; ../../../../etc/passwd escapes to the system file.
- `av-lfi` / `path_traversal` at `http://av-lfi.lab.test/view?doc`: the same unsanitised join on the doc parameter.
- `dvwa` / `path_traversal` at `http://dvwa.lab.test/vulnerabilities/fi/?page`: fi low.php includes $_GET['page']; ../../../../etc/passwd (or /etc/passwd) discloses the file (local file inclusion / path traversal).

