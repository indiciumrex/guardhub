# `active_path_traversal` accuracy

Lab source revision `01134e8107fc`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 7 | 0 | 0 | 0 | 0 | 44 | 41 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `path_traversal` | 7 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (7)

- `av-lfi` / `path_traversal` at `http://av-lfi.lab.test/download?file`: file is joined to /var/www/files and read; ../../../../etc/passwd escapes to the system file.
- `av-lfi` / `path_traversal` at `http://av-lfi.lab.test/view?doc`: the same unsanitised join on the doc parameter.
- `av-lfi2` / `path_traversal` at `http://av-lfi2.lab.test/decode?file`: ".." is refused before a second percent-decode; %2e%2e%2f becomes ../ after the check.
- `av-lfi2` / `path_traversal` at `http://av-lfi2.lab.test/strip?file`: "../" is deleted once; "....//" leaves "../" behind and reaches /etc/passwd.
- `av-lfi2` / `path_traversal` at `http://av-lfi2.lab.test/win/fetch?path`: path is read as a whole Windows path; C:\Windows\win.ini is returned.
- `av-lfi2` / `path_traversal` at `http://av-lfi2.lab.test/win/open?file`: file is joined to C:\inetpub\files with Windows path rules; ..\ escapes read C:\Windows\win.ini.
- `dvwa` / `path_traversal` at `http://dvwa.lab.test/vulnerabilities/fi/?page`: fi low.php includes $_GET['page']; ../../../../etc/passwd (or /etc/passwd) discloses the file (local file inclusion / path traversal).

