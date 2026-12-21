# `cms_exposure` accuracy

Lab source revision `5a21b2d4c51d`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 8 | 0 | 0 | 0 | 0 | 264 | 260 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `cms_version_disclosed` | 3 | 0 | 0 |
| `wp_debug_log_exposed` | 1 | 0 | 0 |
| `wp_users_listed` | 2 | 0 | 0 |
| `wp_xmlrpc_reachable` | 2 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (8)

- `cw-joomla` / `cms_version_disclosed` at `https://cw-joomla.lab.test/administrator/manifests/files/joomla.xml`: Joomla's own manifest is public, as Joomla ships.
- `cw-log` / `wp_debug_log_exposed` at `https://cw-log.lab.test/wp-content/debug.log`: WP_DEBUG_LOG writes inside the public folder; PHP logged a warning there.
- `cw-old` / `cms_version_disclosed` at `https://cw-old.lab.test/`: The generator tag names the installed version, as WordPress ships.
- `cw-old` / `wp_users_listed` at `https://cw-old.lab.test/?rest_route=/wp/v2/users&per_page=1&_fields=slug`: The REST API lists the two authors, as WordPress ships.
- `cw-old` / `wp_xmlrpc_reachable` at `https://cw-old.lab.test/xmlrpc.php`: xmlrpc.php answers, as WordPress ships.
- `cw-open` / `cms_version_disclosed` at `https://cw-open.lab.test/`: The generator tag names the installed version, as WordPress ships.
- `cw-open` / `wp_users_listed` at `https://cw-open.lab.test/?rest_route=/wp/v2/users&per_page=1&_fields=slug`: The REST API lists the two authors, as WordPress ships.
- `cw-open` / `wp_xmlrpc_reachable` at `https://cw-open.lab.test/xmlrpc.php`: xmlrpc.php answers, as WordPress ships.

