# `js_libraries` accuracy

Lab source revision `8e31b35857b3`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 50.0% | 7 | 0 | 0 | 7 | 0 | 307 | 295 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `vulnerable_js_library` | 7 | 0 | 7 |

## False positives (0)

None.

## False negatives (7)

- `airflow` / `vulnerable_js_library` at `http://airflow.lab.test:8080/static/dist/moment.fc306188ce639c2310c3.js` (outside the declared scope): JS oracle (retire.js, CI header-truth, 2026-12): moment.js 2.30.1 by file content, CVE-2026-17495. OSV (recorded 2026-11-23, test_corpus/osv): npm moment@2.30.1 has 1 advisory.
- `grafana` / `vulnerable_js_library` at `http://grafana.lab.test:3000/public/build/4315.04038860e30ccfb6f1fb.js` (outside the declared scope): JS oracle (retire.js 6.1.1, repository pinned at RetireJS commit 0a99704, local lab run 2026-11-23): the bundle (909850 bytes) contains DOMPurify 3.2.4 (22 vulnerabilities) and lodash 4.17.21 (2 vulnerabilities: CVE-2025-13465, CVE-2026-4800). OSV (recorded 2026-11-23, test_corpus/osv): npm dompurify@3.2.4 has 22 advisories.
- `grafana` / `vulnerable_js_library` at `http://grafana.lab.test:3000/public/build/6029.0549a3fcb50e73c4b256.js` (outside the declared scope): JS oracle (retire.js 6.1.1, repository pinned at RetireJS commit 0a99704, local lab run 2026-11-23): the bundle (409895 bytes) contains moment.js 2.30.1, 1 vulnerability (CVE-2026-17495). OSV (recorded 2026-11-23, test_corpus/osv): npm moment@2.30.1 has 1 advisory.
- `mongo-express` / `vulnerable_js_library` at `http://mongo-express.lab.test:8081/public/vendor-93f5fc3ae20e0dfd68cb.min.js` (outside the declared scope): JS oracle (retire.js, CI header-truth, 2026-12): the bundle (131153 bytes, read from the pinned image's /app/build) contains bootstrap 3.4.1 (CVE-2024-6485, CVE-2025-1647) and jquery 3.6.3 (none), by file content. OSV (recorded, test_corpus/osv): npm bootstrap@3.4.1 has 2 advisories.
- `oa-flink` / `vulnerable_js_library` at `http://oa-flink.lab.test:8081/main.a877f62051d76ab2.js` (outside the declared scope): JS oracle (retire.js, same run): @angular/core 20.1.3 by file content inside the dashboard's webpack main bundle, 6 CVEs. Outside: @angular/core (Angular 2+) is not in js_libraries' catalogue, and the bundle carries no library banner.
- `oa-nomad` / `vulnerable_js_library` at `http://oa-nomad.lab.test:4646/ui/assets/vendor-4b3e7c408fb42152a83056755a483c83.js` (outside the declared scope): JS oracle (retire.js, same run): moment.js 2.30.1 by file content inside the Ember vendor bundle, CVE-2026-17495. Outside: moment is bundled into vendor-*.js, not shipped as its own file; js_libraries reads a script's first 256 KiB for the library's banner (docs/checks/js_libraries.md, Limits).
- `portainer` / `vulnerable_js_library` at `http://portainer.lab.test:9000/vendor.21cefab7228e04e3f0a8.js` (outside the declared scope): JS oracle (retire.js, CI header-truth, 2026-12): the bundle contains moment.js 2.30.1 (CVE-2026-17495) and bootstrap 3.4.1 (CVE-2024-6485, CVE-2025-1647), by file content. OSV (recorded, test_corpus/osv): npm moment@2.30.1 and bootstrap@3.4.1 have advisories.

## True positives (7)

- `airflow` / `vulnerable_js_library` at `http://airflow.lab.test:8080/static/appbuilder/js/bootstrap.min.js`: JS oracle (retire.js, CI header-truth, 2026-12): bootstrap 3.4.1 by file content, CVE-2024-6485 and CVE-2025-1647. It is the 4th script of /login/ (Flask-AppBuilder 4.5.4 init.html), 39680 bytes, banner "Bootstrap v3.4.1 (https://getbootstrap.com/)" at byte 0. OSV (recorded 2026-12-05, test_corpus/osv): npm bootstrap@3.4.1 has 2 advisories (GHSA-vxmc-5x29-h64v, GHSA-q58r-hwc8-rm9j).
- `js-bootstrap` / `vulnerable_js_library` at `https://js-bootstrap.lab.test/static/bootstrap.min.js`: JS oracle (retire.js 6.1.1, repository pinned at RetireJS commit 0a99704, local lab run 2026-11-23): /static/bootstrap.min.js is bootstrap 3.3.7 by its content, 8 vulnerabilities incl. CVE-2018-14040, CVE-2018-14042, CVE-2019-8331. OSV (recorded 2026-11-23, test_corpus/osv): npm bootstrap@3.3.7 has 7 advisories.
- `js-cdn` / `vulnerable_js_library` at `https://code.jquery.com/ui/1.12.1/jquery-ui.min.js`: JS oracle (retire.js 6.1.1, repository pinned at RetireJS commit 0a99704, local lab run 2026-11-23): the script URL is jquery-ui 1.12.1 (uri), 4 vulnerabilities: CVE-2021-41182, CVE-2021-41183, CVE-2021-41184, CVE-2022-31160. OSV (recorded 2026-11-23, test_corpus/osv): npm jquery-ui@1.12.1 has 4 advisories.
- `js-jquery` / `vulnerable_js_library` at `https://js-jquery.lab.test/static/jquery.min.js`: JS oracle (retire.js 6.1.1, repository pinned at RetireJS commit 0a99704, local lab run 2026-11-23): /static/jquery.min.js is jquery 1.12.4 by its content (filecontent), 6 vulnerabilities incl. CVE-2015-9251, CVE-2019-11358, CVE-2020-11022, CVE-2020-11023. OSV (recorded 2026-11-23, test_corpus/osv): npm jquery@1.12.4 has 4 advisories.
- `js-moment` / `vulnerable_js_library` at `https://js-moment.lab.test/static/moment.js`: JS oracle (retire.js 6.1.1, repository pinned at RetireJS commit 0a99704, local lab run 2026-11-23): /static/moment.js is moment.js 2.18.1 by its content, 3 vulnerabilities: CVE-2017-18214, CVE-2022-24785, CVE-2022-31129. OSV (recorded 2026-11-23, test_corpus/osv): npm moment@2.18.1 has 3 advisories.
- `juice-shop` / `vulnerable_js_library` at `http://cdnjs.cloudflare.com/ajax/libs/jquery/2.2.4/jquery.min.js`: JS oracle (retire.js 6.1.1, repository pinned at RetireJS commit 0a99704, local lab run 2026-11-23): the home page loads //cdnjs.cloudflare.com/ajax/libs/jquery/2.2.4/jquery.min.js, jquery 2.2.4 by its URL, 6 vulnerabilities incl. CVE-2015-9251, CVE-2019-11358, CVE-2020-11022, CVE-2020-11023. OSV (recorded 2026-11-23, test_corpus/osv): npm jquery@2.2.4 has 4 advisories.
- `oa-solr` / `vulnerable_js_library` at `http://oa-solr.lab.test:8983/solr/libs/angular.min.js?_=10.1.0`: JS oracle (retire.js, same run): AngularJS 1.8.0 by file content (the minified banner 'AngularJS v1.8.0 (c) 2010-2020 Google'). OSV (recorded 2026-12-24, test_corpus/osv): npm angular@1.8.0 has 10 advisories.

