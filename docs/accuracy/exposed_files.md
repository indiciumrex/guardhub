# `exposed_files` accuracy

Lab source revision `bd0eb6cf1fa5`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 21 | 0 | 0 | 0 | 0 | 147 | 126 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `api_docs_exposed` | 3 | 0 | 0 |
| `archive_backup_exposed` | 1 | 0 | 0 |
| `ci_config_exposed` | 2 | 0 | 0 |
| `database_dump_exposed` | 2 | 0 | 0 |
| `default_page_exposed` | 1 | 0 | 0 |
| `ds_store_exposed` | 1 | 0 | 0 |
| `phpinfo_exposed` | 1 | 0 | 0 |
| `source_backup_exposed` | 1 | 0 | 0 |
| `source_map_exposed` | 7 | 0 | 0 |
| `vcs_metadata_exposed` | 2 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (21)

- `ef-archive` / `archive_backup_exposed` at `https://ef-archive.lab.test/backup.tar.gz`: Files oracle (curl + libmagic, lab run 2026-11-23): /backup.tar.gz: libmagic 'gzip compressed data, from Unix'.
- `ef-default` / `default_page_exposed` at `https://ef-default.lab.test/`: Files oracle (curl + Python html.parser, lab run 2026-11-23): home page title 'Welcome to nginx!', the nginx image's own stock page (copied by ef-init.sh).
- `ef-dsstore` / `ds_store_exposed` at `https://ef-dsstore.lab.test/.DS_Store`: Files oracle (curl + libmagic, lab run 2026-11-23): /.DS_Store: libmagic 'Apple Desktop Services Store'.
- `ef-dump` / `database_dump_exposed` at `https://ef-dump.lab.test/backup.sql`: Files oracle (curl + libmagic, lab run 2026-11-23): /backup.sql: libmagic 'ASCII text', MySQL dump header and INSERT INTO data rows.
- `ef-dumpgz` / `database_dump_exposed` at `https://ef-dumpgz.lab.test/db.sql.gz`: Files oracle (curl + libmagic, lab run 2026-11-23): /db.sql.gz: libmagic 'gzip compressed data, max compression, from Unix'; decompressed: PostgreSQL dump header and COPY ... FROM stdin data rows.
- `ef-gitlabci` / `ci_config_exposed` at `https://ef-gitlabci.lab.test/.gitlab-ci.yml`: Files oracle (curl): /.gitlab-ci.yml: GitLab CI keywords (top-level stages: and job script:).
- `ef-hg` / `vcs_metadata_exposed` at `https://ef-hg.lab.test/.hg/requires`: Files oracle (curl): /.hg/requires: Mercurial repository format requirements (revlogv1, dotencode, fncache, generaldelta, sparserevlog, store).
- `ef-jenkins` / `ci_config_exposed` at `https://ef-jenkins.lab.test/Jenkinsfile`: Files oracle (curl): /Jenkinsfile: a declarative Jenkins pipeline (pipeline { ... stages { ... }).
- `ef-phpbak` / `source_backup_exposed` at `https://ef-phpbak.lab.test/wp-config.php.bak`: Files oracle (curl + libmagic, lab run 2026-11-23): /wp-config.php.bak: libmagic 'PHP script, ASCII text'.
- `ef-phpinfo` / `phpinfo_exposed` at `https://ef-phpinfo.lab.test/phpinfo.php`: Files oracle (curl): /phpinfo.php: phpinfo() output signature (<title>phpinfo(), 'PHP Version' and 'Zend Engine').
- `ef-sourcemap` / `source_map_exposed` at `https://ef-sourcemap.lab.test/static/app.js.map`: Files oracle (curl + Python html.parser, lab run 2026-11-23): home page script /static/app.js -> /static/app.js.map: HTTP 200, version 3, 2 sources, 2 embedded (sourcesContent).
- `ef-svn` / `vcs_metadata_exposed` at `https://ef-svn.lab.test/.svn/wc.db`: Files oracle (curl + libmagic): /.svn/wc.db: libmagic 'SQLite 3.x database', a Subversion working-copy database.
- `ef-swaggerjson` / `api_docs_exposed` at `https://ef-swaggerjson.lab.test/swagger.json`: Files oracle (curl + JSON): /swagger.json: an OpenAPI 3.0.1 specification (top-level "openapi" version key and "paths").
- `ef-swaggerui` / `api_docs_exposed` at `https://ef-swaggerui.lab.test/swagger-ui.html`: Files oracle (curl): /swagger-ui.html: a Swagger UI HTML page (SwaggerUIBundle bundle marker).
- `grafana` / `source_map_exposed` at `http://grafana.lab.test:3000/public/build/runtime.a83631aa5c22ce7c0887.js.map`: Files oracle (curl + Python html.parser, local run of the pinned image, 2026-11-23): / -> same-host redirect -> /login (200), whose script runtime.a83631aa5c22ce7c0887.js maps to this file: HTTP 200, version 3, 21 sources, 21 embedded (sourcesContent), served without authentication as Grafana ships. Missing from this manifest at first; CI's accuracy run 45116314006 surfaced it as a false positive.
- `juice-shop` / `api_docs_exposed` at `http://juice-shop.lab.test:3000/api-docs`: Files oracle (CI header-truth, curl: /api-docs -> api-doc kind=Swagger UI) and the scanner both confirm juice-shop serves the Swagger-UI API documentation at /api-docs (SwaggerUIBundle marker), content-confirmed and distinct from the SPA shell: a real, documented exposed API-docs UI.
- `ks-smap-clean` / `source_map_exposed` at `https://ks-smap-clean.lab.test/static/app.min.js.map`: Files oracle (curl + Python html.parser, lab run 2026-12-03): /static/app.min.js -> /static/app.min.js.map, HTTP 200, version 3, 2 embedded sources (sourcesContent); gitleaks finds no credential in the reconstructed source.
- `ks-smap-gh` / `source_map_exposed` at `https://ks-smap-gh.lab.test/static/app.min.js.map`: Files oracle (curl + Python html.parser, lab run 2026-12-03): /static/app.min.js -> /static/app.min.js.map, HTTP 200, version 3, 2 embedded sources (sourcesContent).
- `ks-smap-live` / `source_map_exposed` at `https://ks-smap-live.lab.test/static/app.min.js.map`: Files oracle (curl + Python html.parser, lab run 2026-12-03): /static/app.min.js -> /static/app.min.js.map, HTTP 200, version 3, 2 embedded sources (sourcesContent).
- `ks-smap-test` / `source_map_exposed` at `https://ks-smap-test.lab.test/static/app.min.js.map`: Files oracle (curl + Python html.parser, lab run 2026-12-03): /static/app.min.js -> /static/app.min.js.map, HTTP 200, version 3, 1 embedded source (sourcesContent).
- `portainer` / `source_map_exposed` at `http://portainer.lab.test:9000/runtime.50ce8deb4b101ed5ed67.js.map`: Files oracle (CI header-truth, 2026-12): /runtime.50ce8deb4b101ed5ed67.js.map -> HTTP 200, version 3, 18 sources, 18 embedded (sourcesContent), served without authentication as Portainer ships it (the 2.45.4 release tarball contains public/runtime.50ce8deb4b101ed5ed67.js.map, 20651 bytes). vendor.*.js.map and main.*.js.map are over 256 KiB (not reconstructed, outside the scanner's read cap).

