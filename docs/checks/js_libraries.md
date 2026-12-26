# Check `js_libraries` — JavaScript libraries with known vulnerabilities

- **Code:** `apps/scanner/internal/checks/js_libraries.go` · tests: `js_libraries_test.go`
- **i18n:** `checks.json` → `js_libraries` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0013)
- **Accuracy:** [`docs/accuracy/js_libraries.md`](../accuracy/js_libraries.md) · **Decision record:** [ADR-0007](../adr/0007-phase4a-depth-methodology.md) ("technology + known CVEs")

## What it detects

| Finding key | Severity | Params | When |
|---|---|---|---|
| `vulnerable_js_library` | medium | `library`, `version`, `advisories`, `fixed_version`, `script` | the home page loads a catalogued library at a **certain** version, and OSV lists at least one advisory (not withdrawn) for that exact npm version |

One finding per (library, version), at the first script that shows it. The finding's location
is `<script URL>#<npm package>`, so a bundle holding several catalogued libraries gives one
finding (and one fingerprint) per library; the `script` param is the plain URL.

**Severity (ADR-0007 rubric):** medium.

- Client-side library flaws (mostly cross-site scripting, prototype pollution) need extra
  conditions: the page must pass attacker-controlled input to the affected function, and a
  victim must load it.
- GuardHub cannot see that from outside. So it is never high, however the advisory itself is
  scored: "nothing is high because a related CVE score is high".

## When a version counts as certain

- **Same-origin scripts:** the file is fetched and the version is read from the **library's own
  banner comment**, as its distribution files ship it (for example `/*! jQuery v1.12.4 |`,
  `* Bootstrap v3.3.7 (http://getbootstrap.com)`, `//! moment.js` + `//! version : 2.18.1`).
  - **File names are never trusted:** `/static/jquery-1.8.3.min.js` that contains jQuery 3.7.1 is
    jQuery 3.7.1.
  - **A mention elsewhere is not a banner:** for example "needs jQuery v1.12.4" in a comment.
- **Cross-origin scripts are never fetched.** Their version is read from the path of a
  well-known CDN that serves exactly one version per URL:
  - code.jquery.com;
  - cdnjs.cloudflare.com (`/ajax/libs/<name>/<version>/`);
  - cdn.jsdelivr.net (`/npm/<pkg>@<version>/`) and unpkg.com (`/<pkg>@<version>/`), exact
    versions only (`jquery@3` is a range and is skipped);
  - ajax.googleapis.com;
  - BootstrapCDN.

**Catalogue:**

| npm package | Banner / CDN names |
|---|---|
| `jquery` | `jQuery v…`, `jQuery JavaScript Library v…` |
| `jquery-ui` | `jQuery UI - v…` (the full build) |
| `jquery-migrate` | `jQuery Migrate v…` |
| `bootstrap` | `Bootstrap v… (getbootstrap.com)` (cdnjs: `twitter-bootstrap`, `bootstrap`) |
| `angular` | `@license AngularJS v…`, or the minified files' `/*` `AngularJS v…`; either followed by its `(c) 2010-… Google` line (AngularJS 1.x) |
| `moment` | `//! moment.js` / `//! version : …` |
| `handlebars` | `@license handlebars v…` |
| `dompurify` | `/*! @license DOMPurify …` |
| `vue` | `* Vue.js v…` (Vue 2) |
| `knockout` | `Knockout JavaScript library v…` |
| `underscore` | `// Underscore.js …` followed by `// https://underscorejs.org` (cdnjs: `underscore.js`) |
| `jquery-validation` | `/*! jQuery Validation Plugin - v… - <date>` (cdnjs: `jquery-validate`) |
| `axios` | `/* axios v… \| (c) … by Matt Zabriskie */` (0.x) or `/*! Axios v… Copyright (c) … Matt Zabriskie` (1.x) |
| `chart.js` | `* Chart.js v…` followed by `* https://www.chartjs.org` (cdnjs: `Chart.js`) |
| `select2` | `/*! Select2 … \| https://github.com/select2/select2/blob/master/LICENSE.md */` |
| `markdown-it` | `/*! markdown-it … https://github.com/markdown-it/markdown-it @license MIT */` |
| `ua-parser-js` | `* UAParser.js v…` followed by its description line (cdnjs: `UAParser.js`) |
| `jszip` | `JSZip v… - A JavaScript class for generating and reading zip files` |
| `datatables.net` | `/*!` `DataTables …` followed by `©… SpryMedia Ltd` (cdnjs: `datatables`) |
| `video.js` | `@license` `* Video.js … <http://videojs.com/>` |
| `quill` | `* Quill Editor v…` followed by `* https://quilljs.com/` |
| `swiper` | `* Swiper …` followed by `* Most modern mobile touch slider` (cdnjs: `Swiper`) |
| `react-dom` | `/** @license React v…` followed by `* react-dom.production.min.js` (or `.development.js`) |
| `bootstrap-select` | `* Bootstrap-select v… (https://developer.snapappointments.com/bootstrap-select)` |
| `highcharts` | `Highcharts JS v… (<date>)` followed by `(c) … Torstein Honsi` |

Each second-set banner (`js_libraries_more.go`, 2026-12) was read from the real npm dist file,
and each needs the text around the version that only that banner has, so a mention ("tested with
Chart.js v2.9.3") is not a banner. cdnjs names are matched exactly (`Chart.js`, not `chart.js`).

**Bundles:** the banner is searched anywhere in the first 256 KiB of a same-origin script, so a
vendor bundle that keeps the libraries' `/*! … */` license comments is read library by library.

Anything else is out of scope, deliberately where the dist banner gives no certain version:
lodash and marked (no version in the banner), protobufjs (6.10.1's banner says v6.10.0),
pdfjs-dist (a code literal, not a banner), tinymce (the lab's oracle does not read its banner).
lodash credits "Underscore.js 1.8.3" in its banner; that is never read as Underscore.

## Limits (declared scope)

- **Scripts:** the first 10 `<script src>` tags of the home page (after same-host redirects).
  - At most 6 same-origin scripts are fetched.
  - Each script is read up to the probe's 256 KiB cap. A banner further into a large bundle is
    not seen.
- **Server software versions are out of scope** (`Server`, `X-Powered-By`). Distributions
  backport security fixes without changing the version string, so the version does not decide
  the vulnerability. `info_leak` reports the disclosure itself.
- **Data sent to OSV (`api.osv.dev`, ADR-0006 §7):** only npm package names and versions,
  never the target.
  - The OSV requests do not count against the per-scan request budget for the target.
  - At most 100 advisory records are fetched per scan.
  - When OSV cannot be reached, the check reports an error. It never reports "no
    vulnerabilities".

## Validation

**Lab targets** (`js-*`, `nginx/js.conf`, `jslab/`): `clean`'s headers and TLS, plus the
libraries' **real distribution files from npm** at exact versions, baked into the image at build
time.

- **Positives:**
  - jQuery 1.12.4 (`js-jquery`);
  - Bootstrap 3.3.7 (`js-bootstrap`);
  - Moment 2.18.1 (`js-moment`);
  - jQuery UI 1.12.1 from code.jquery.com (`js-cdn`, never fetched).
- **Negatives:**
  - jQuery 3.7.1 (`js-current`);
  - jQuery 3.7.1 named `jquery-1.8.3.min.js` (`js-renamed`);
  - a comment mentioning jQuery v1.12.4 (`js-mention`).
- **Second set (2026-12):**
  - `js-more1`, `js-more2`, `js-more3`: 13 libraries at vulnerable versions, one dist file each;
  - `js-bundle`: one `vendor.js` with Underscore 1.12.0 and Bootstrap-select 1.13.5 (two
    findings) and JSZip 3.10.2 (current, none);
  - `js-morecdn`: six of them from cdnjs, never fetched;
  - `js-morecurrent`: current releases of six, banners read, no advisory (negative);
  - `js-moremention`: a comment naming vulnerable versions of all of them (negative).
    retire.js reads a bare "Quill Editor v1.3.7" as Quill; GuardHub also needs the next banner
    line, so that line is a unit test, not part of the page.
- **Third-party apps:**
  - Juice Shop loads jQuery 2.2.4 from cdnjs: a positive.
  - Grafana's bundles hold vulnerable Moment, DOMPurify and lodash past the 256 KiB read and
    outside the catalogue. These are marked as outside the declared scope.

**Independent truth:** `test_corpus/oracles/js/oracle_js.mjs`, run by `oracles/headers/run.sh`
in CI's `header-truth` job on every site target.

- **retire.js 6.1.1**, its own matchers unmodified:
  - `scanFileContent` for same-origin scripts, judged by content only;
  - `scanUri` for cross-origin ones.
- **The vulnerability repository** is pinned to a RetireJS commit and checked by sha256.
- **Key:** `vulnerable_js_library:<script URL>#<name>`, the name from retire.js's own repository
  (its `npmname`, else the component), once per (name, version) at the first script.
- **The OSV answers the lab replays** (`test_corpus/osv`, `osv/site-queries.txt`) were recorded
  from api.osv.dev. They agree with retire.js on every lab library version.

`compare.py` fails the job on any manifest mismatch.
