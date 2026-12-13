# Check `frontend_sca` — vulnerable libraries inside a site's JavaScript

- **Code:** `apps/scanner/internal/checks/frontend_sca.go` (engine shared with `js_libraries.go`) · tests: `frontend_sca_test.go`
- **i18n:** `checks.json` → `frontend_sca` (en, tr)
- **Module:** ships disabled (migration 0049), **starter** plan (the same as `js_libraries`)
- **Accuracy:** [`docs/accuracy/frontend_sca.md`](../accuracy/frontend_sca.md)

## What it detects

| Finding key | Severity | Params | When |
|---|---|---|---|
| `vulnerable_js_library` | medium | `library`, `version`, `advisories`, `fixed_version`, `script` | a script the home page loads contains a catalogued library at a **certain** version, and OSV lists at least one advisory (not withdrawn) for that exact npm version |

- One finding per (library, version), at the first script that shows it.
- The location is `<script URL>#<npm name>`, so one bundle that holds several libraries gives one finding each.
- Severity follows the same rule as `js_libraries` (ADR-0007): medium, never high, because the page
  must pass attacker input to the affected function and GuardHub cannot see that from outside.

## Single owner: it takes over `js_libraries`' finding

`frontend_sca` owns `vulnerable_js_library` (`"owner": "frontend_sca"` on `js_libraries`' key in
`packages/shared/check-ids.json`):

- While `frontend_sca` is switched off, `js_libraries` keeps reporting, so no surface goes unscanned.
- Once both run in one scan, the library is reported once, by `frontend_sca`
  (`apps/scanner/internal/checks/ownership.go`).
- `frontend_sca` reads everything `js_libraries` reads (the same banners and CDN paths), so the
  hand-over loses nothing.

## What it reads beyond `js_libraries`

| | `js_libraries` | `frontend_sca` |
|---|---|---|
| Script tags read | first 10 | first 40 |
| Same-origin scripts fetched | 6 | 30 (64 MiB in all) |
| Bytes read per script | 256 KiB (the probe's page cap) | whole, up to 16 MiB |
| Version evidence | banner comment, CDN path | banner comment, CDN path, **bundled code** |

**Bundled code.** Build tools (webpack, Vite, esbuild, Rollup) merge libraries into the site's own
bundle and usually drop their banner comments. `frontend_sca` then reads the version from the
assignment the library's own code makes, and only next to code that only that library has. The
identifiers of each statement must name the same object:

| npm package | Marker (as the library's source declares it; minifiers keep the property names) |
|---|---|
| `moment` | `hooks.version = '…'`, the next statement, then `hooks.fn = …` and, within 1000 bytes, `hooks.isMoment =` |
| `dompurify` | `DOMPurify.version = '…'` directly followed by `DOMPurify.removed = []` |
| `lodash` | `VERSION = '…'` followed by `LARGE_ARRAY_SIZE = 200` and lodash's core-js error text, or (constant inlined) `lodash.VERSION = '…'` followed by its `['bind', 'bindKey', 'curry', 'curryRight', 'partial', 'partialRight']` list |
| `bootstrap` (3.x) | the alert plugin: `Alert.VERSION = '3.…'`, `Alert.TRANSITION_DURATION = 150`, `Alert.prototype.close = function` |

A version string alone, a mention in a comment, or the same shape on different objects never
counts. A library whose banner the same script also carries is reported once.

## Limits (declared scope)

- Only the home page's `<script src>` tags (after same-host redirects); chunks loaded later by the
  application are not followed.
- Cross-origin scripts are never fetched; only well-known CDN paths give a version (as in
  `js_libraries`).
- A library outside the catalogue, or bundled in a form the markers do not know, is not reported
  (a miss, never a guess).
- **Request budget.** A script another check already read whole (through the scan's GET cache)
  is reused at no cost. A new fetch is made only while more than 60 requests of the scan budget
  (220 by default) remain; below that the check stops fetching and reports what it found, without
  an error, so the checks after it still run. Full-lab run 49143948857 showed why: without the
  reserve, WordPress ran out of budget and `frontend_sca` and `cloud_storage` both failed.
- **Data sent to OSV** (`api.osv.dev`, ADR-0006 §7): npm package names and versions only, never the
  target. When OSV cannot be reached, the check reports an error, never "no vulnerabilities".

## Validation

**Lab targets** (`jslab/bundles.sh`, nginx `js.conf`): real npm packages, bundled at image build
time by a pinned esbuild.

- **Positives:**
  - `js-bundle`: moment 2.18.1 and lodash 4.17.15 bundled after 300 KB of application code, and
    Bootstrap 3.3.7 minified, all without banners;
  - `js-late`: jQuery 1.12.4 as the ninth script.
- **Negative:** `js-bundleclean`: jQuery 3.7.1 and dayjs bundled, plus application code that only
  looks like the markers.
- Every existing `js-*` target and third-party app (Juice Shop, Airflow, Grafana, Portainer,
  mongo-express) is a target too. Their bundled moment, DOMPurify, lodash and Bootstrap were outside
  `js_libraries`' scope and are inside this one.

**Independent truth:** `test_corpus/oracles/js/oracle_js.mjs` (retire.js 6.1.1 with its pinned
repository, unmodified matchers). Since frontend_sca it also writes `fsca_keys`: one key per
(library, version) at the first script that shows it, with retire.js's component name mapped to
the npm package. `compare.py` fails CI's `header-truth` job on any manifest mismatch.

Unit tests also check the markers on whole real bundles (`FSCA_BUNDLES`, run by hand): esbuild and
terser builds of the npm packages, the packages' own dist files, and 56 bundles of 17 other popular
libraries (jQuery 3, React DOM, Vue 3, Angular, Chart.js, axios, Underscore, Backbone,
moment-timezone, dayjs, Luxon, Bootstrap 4/5, lodash-es, sanitize-html, Highcharts, Select2), which
must give nothing.
