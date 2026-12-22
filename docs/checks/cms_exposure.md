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
| `wp_core_vulnerable` | medium | that WordPress version is listed by an OSV record |
| `wp_plugin_vulnerable` | medium | a plugin the home page loads, at a certain version, is listed by an OSV record |
| `wp_theme_vulnerable` | medium | a theme the home page loads, at its style.css version, is listed by an OSV record |

## How it works (GET only)

1. The home page (the request every check shares) shows which system it is: WordPress' generator tag, its
   REST link or files under `/wp-content/` and `/wp-includes/`; Joomla's generator tag.
2. Only then that system's own addresses are requested: three for WordPress, one for Joomla, none for any
   other site.

3. WordPress plugins and themes are taken only from the home page's own asset addresses
   (`/wp-content/plugins/<slug>/…`, `/wp-content/themes/<slug>/…` on the site itself): no name is ever guessed or
   enumerated. A plugin's version is certain only when two sources agree: `readme.txt`'s `Stable tag` and the `?ver=`
   WordPress puts on that plugin's own assets (up to 8 readmes). A theme's version is the `Version` in its
   `style.css` header, which is what WordPress itself reads (up to 2: a child theme and its parent).
4. Core (from the generator tag), plugins and themes are looked up in OSV, which carries the CVE list's WordPress
   records (CNAs Wordfence, Patchstack, WPScan). Only the ecosystem, the public slug and the version are sent,
   never the site. OSV does not match WordPress versions itself, so every record of the package is fetched and
   the version is placed here: only `ECOSYSTEM` ranges and explicit version lists count, for the package's own
   ecosystem (`WordPress:Plugin`, `WordPress:Theme`; core under `WordPress:Core` and the older `WordPress`). A
   record with only commit (GIT) ranges, or a version that does not parse (`2.0-beta`, `trunk`), is never guessed.

The users request asks for one entry and only its public name; the evidence masks it and keeps the total.
Nothing of the log's content is kept, only the date of its first entry. No login is tried and XML-RPC is never called.

## Not reported (false-positive discipline)

- pages that quote these markers as text, and pages served at these addresses;
- a JSON list without WordPress' own total header; 401 and 403 answers;
- a generator tag without a version;
- a plugin whose readme and asset `?ver=` disagree, or whose assets carry no `?ver=` (its readme is not even
  read); `Stable tag: trunk`; a readme or style.css that is an HTML page; a style.css without a theme header;
- plugin files served from another host (a CDN copy is not proof of what the site runs);
- a plugin's record under a theme's slug (or the reverse); withdrawn records; GIT-only ranges.

## Left to other checks

`/wp-login.php`: `open_admin`. Installers: `default_creds`. Copies of `wp-config.php`: `exposed_files`.

## Outside the declared scope

- plugins that the home page does not load, and plugins without `?ver=` on their assets (no enumeration);
- records OSV does not have: OSV carries only CVE-numbered WordPress issues, and its core coverage is thin
  (10 records on 2026-12-23, against hundreds of core CVEs); a synced WordPress feed is a later step;
- Joomla core and extension vulnerabilities (Joomla's version is reported, not looked up);
- a version shown only in the RSS feed or in file addresses; WordPress in a subfolder;
- whether XML-RPC logins are switched off (that takes a POST); other systems (Drupal, TYPO3, PrestaShop).

## Validation (Gate L)

The `cw-*` lab targets (`test_corpus/nginx/cw.conf`, `test_corpus/cw/`) are real, installed WordPress 6.8.3
and 5.4.1 and Joomla 5.4.1 sites; every other lab target is a negative. `CW_PLUGINS` adds lab copies of
plugins under their real slugs (`cw/wordpress.sh`: a header version, one script WordPress loads with it, a
readme): `cw-old` contact-form-7 5.3.1 and `cw-open` wpforms-lite 1.8.1.2 (vulnerable), `cw-open`
contact-form-7 6.1.4 (no record), `cw-hard` contact-form-7 6.1.4 with a readme that still says 5.3.1
(not certain: nothing). The OSV answers are the replay in `test_corpus/osv` (recorded 2026-12-23). Independent oracle (CI header-truth):
`test_corpus/oracles/cms` asks in other ways: a real XML-RPC call, the whole user list checked against the
authors' public pages, the version in the RSS feed or language pack, every log line parsed; for components, WordPress' own account of
its code (a lab-only `/?cw_truth=1` that reads the plugin and theme headers the way WordPress does) and its own
range evaluation over the recorded OSV files. `compare.py` fails
unless its keys equal the manifests'. WPScan is not used: its licence restricts commercial use. Scorecard:
`docs/accuracy/cms_exposure.md`.
