# `cms_exposure` accuracy

Lab source revision `8e31b35857b3`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 12 | 0 | 0 | 0 | 0 | 307 | 303 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `cms_version_disclosed` | 3 | 0 | 0 |
| `wp_core_vulnerable` | 2 | 0 | 0 |
| `wp_debug_log_exposed` | 1 | 0 | 0 |
| `wp_plugin_vulnerable` | 2 | 0 | 0 |
| `wp_users_listed` | 2 | 0 | 0 |
| `wp_xmlrpc_reachable` | 2 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (12)

- `cw-joomla` / `cms_version_disclosed` at `https://cw-joomla.lab.test/administrator/manifests/files/joomla.xml`: Joomla's own manifest is public, as Joomla ships.
- `cw-log` / `wp_debug_log_exposed` at `https://cw-log.lab.test/wp-content/debug.log`: WP_DEBUG_LOG writes inside the public folder; PHP logged a warning there.
- `cw-old` / `cms_version_disclosed` at `https://cw-old.lab.test/`: The generator tag names the installed version, as WordPress ships.
- `cw-old` / `wp_core_vulnerable` at `https://cw-old.lab.test/`: WordPress 5.4.1 is shown in the generator tag; OSV's CVE records list it (5.4 branch fixed in 5.4.18).
- `cw-old` / `wp_plugin_vulnerable` at `https://cw-old.lab.test/wp-content/plugins/contact-form-7/readme.txt`: Lab copy of contact-form-7 5.3.1: readme Stable tag and the script's ?ver= agree; OSV lists 5.3.1.
- `cw-old` / `wp_users_listed` at `https://cw-old.lab.test/?rest_route=/wp/v2/users&per_page=1&_fields=slug`: The REST API lists the two authors, as WordPress ships.
- `cw-old` / `wp_xmlrpc_reachable` at `https://cw-old.lab.test/xmlrpc.php`: xmlrpc.php answers, as WordPress ships.
- `cw-open` / `cms_version_disclosed` at `https://cw-open.lab.test/`: The generator tag names the installed version, as WordPress ships.
- `cw-open` / `wp_core_vulnerable` at `https://cw-open.lab.test/`: WordPress 6.8.3 is shown in the generator tag; OSV lists it (CVE-2026-60137, fixed in 6.8.6). contact-form-7 6.1.4 is loaded too, and no record lists it.
- `cw-open` / `wp_plugin_vulnerable` at `https://cw-open.lab.test/wp-content/plugins/wpforms-lite/readme.txt`: Lab copy of wpforms-lite 1.8.1.2: readme Stable tag and the script's ?ver= agree; OSV lists 1.8.1.2.
- `cw-open` / `wp_users_listed` at `https://cw-open.lab.test/?rest_route=/wp/v2/users&per_page=1&_fields=slug`: The REST API lists the two authors, as WordPress ships.
- `cw-open` / `wp_xmlrpc_reachable` at `https://cw-open.lab.test/xmlrpc.php`: xmlrpc.php answers, as WordPress ships.

