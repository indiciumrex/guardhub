# Check `cms_exposure` — what WordPress and Joomla tell anyone who asks

- **Code:** `apps/scanner/internal/checks/cms_exposure.go` · tests: `cms_exposure_test.go`
- **i18n:** `checks.json` → `cms_exposure` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0059, starter plan); passive, verified sites only (not on the observe-only list)

## What it detects

| Finding key | Severity | When |
|---|---|---|
| `wp_debug_log_exposed` | medium | `/wp-content/debug.log` serves a text file with PHP's log lines |
| `wp_users_listed` | low | the REST API answers the users address with a list and WordPress' `X-WP-Total` |
| `wp_xmlrpc_reachable` | low | `/xmlrpc.php` answers 405 with exactly WordPress' own sentence |
| `cms_version_disclosed` | low | WordPress' generator tag holds a full version, or Joomla's public manifest does |

## How it works (GET only)

1. The home page (the request every check shares) shows which system it is: WordPress' generator tag, its
   REST link or files under `/wp-content/` and `/wp-includes/`; Joomla's generator tag.
2. Only then that system's own addresses are requested: three for WordPress, one for Joomla, none for any
   other site.

The users request asks for one entry and only its public name; the evidence masks it and keeps the total.
Nothing of the log's content is kept, only the date of its first entry. No login is tried and XML-RPC is never called.

## Not reported (false-positive discipline)

- pages that quote these markers as text, and pages served at these addresses;
- a JSON list without WordPress' own total header; 401 and 403 answers;
- a generator tag without a version.

## Left to other checks

`/wp-login.php`: `open_admin`. Installers: `default_creds`. Copies of `wp-config.php`: `exposed_files`.

## Outside the declared scope

- whether the version is out of date or has known holes; plugin and theme versions;
- a version shown only in the RSS feed or in file addresses; WordPress in a subfolder;
- whether XML-RPC logins are switched off (that takes a POST); other systems (Drupal, TYPO3, PrestaShop).

## Validation (Gate L)

The `cw-*` lab targets (`test_corpus/nginx/cw.conf`, `test_corpus/cw/`) are real, installed WordPress 6.8.3
and 5.4.1 and Joomla 5.4.1 sites; every other lab target is a negative. Independent oracle (CI header-truth):
`test_corpus/oracles/cms` asks in other ways: a real XML-RPC call, the whole user list checked against the
authors' public pages, the version in the RSS feed or language pack, every log line parsed. `compare.py` fails
unless its keys equal the manifests'. WPScan is not used: its licence restricts commercial use. Scorecard:
`docs/accuracy/cms_exposure.md`.
