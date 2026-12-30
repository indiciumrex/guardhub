# `exposed_files` accuracy

Lab source revision `4e1ea7560b0e`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 55 | 0 | 0 | 0 | 0 | 343 | 323 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `api_docs_exposed` | 5 | 0 | 0 |
| `archive_backup_exposed` | 4 | 0 | 0 |
| `ci_config_exposed` | 7 | 0 | 0 |
| `cloud_credentials_exposed` | 1 | 0 | 0 |
| `config_file_exposed` | 6 | 0 | 0 |
| `database_dump_exposed` | 4 | 0 | 0 |
| `database_file_exposed` | 1 | 0 | 0 |
| `default_page_exposed` | 2 | 0 | 0 |
| `deploy_credentials_exposed` | 2 | 0 | 0 |
| `ds_store_exposed` | 1 | 0 | 0 |
| `env_file_exposed` | 1 | 0 | 0 |
| `git_repository_exposed` | 2 | 0 | 0 |
| `ide_config_exposed` | 1 | 0 | 0 |
| `log_file_exposed` | 8 | 0 | 0 |
| `phpinfo_exposed` | 2 | 0 | 0 |
| `source_backup_exposed` | 3 | 0 | 0 |
| `vcs_metadata_exposed` | 5 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (55)

- `ef-archive` / `archive_backup_exposed` at `https://ef-archive.lab.test/backup.tar.gz`: Files oracle (curl + libmagic, lab run 2026-11-23): /backup.tar.gz: libmagic 'gzip compressed data, from Unix'.
- `ef-default` / `default_page_exposed` at `https://ef-default.lab.test/`: Files oracle (curl + Python html.parser, lab run 2026-11-23): home page title 'Welcome to nginx!', the nginx image's own stock page (copied by ef-init.sh).
- `ef-dsstore` / `ds_store_exposed` at `https://ef-dsstore.lab.test/.DS_Store`: Files oracle (curl + libmagic, lab run 2026-11-23): /.DS_Store: libmagic 'Apple Desktop Services Store'.
- `ef-dump` / `database_dump_exposed` at `https://ef-dump.lab.test/backup.sql`: Files oracle (curl + libmagic, lab run 2026-11-23): /backup.sql: libmagic 'ASCII text', MySQL dump header and INSERT INTO data rows.
- `ef-dumpgz` / `database_dump_exposed` at `https://ef-dumpgz.lab.test/db.sql.gz`: Files oracle (curl + libmagic, lab run 2026-11-23): /db.sql.gz: libmagic 'gzip compressed data, max compression, from Unix'; decompressed: PostgreSQL dump header and COPY ... FROM stdin data rows.
- `ef-gitindex` / `git_repository_exposed` at `https://ef-gitindex.lab.test/.git/index`: ef-init.sh serves /.git/index with the Git index signature ("DIRC" + supported version); exposed_files confirms it by content, HEAD and config being absent.
- `ef-gitlabci` / `ci_config_exposed` at `https://ef-gitlabci.lab.test/.gitlab-ci.yml`: Files oracle (curl): /.gitlab-ci.yml: GitLab CI keywords (top-level stages: and job script:).
- `ef-hg` / `vcs_metadata_exposed` at `https://ef-hg.lab.test/.hg/requires`: Files oracle (curl): /.hg/requires: Mercurial repository format requirements (revlogv1, dotencode, fncache, generaldelta, sparserevlog, store).
- `ef-jenkins` / `ci_config_exposed` at `https://ef-jenkins.lab.test/Jenkinsfile`: Files oracle (curl): /Jenkinsfile: a declarative Jenkins pipeline (pipeline { ... stages { ... }).
- `ef-more1` / `archive_backup_exposed` at `https://ef-more1.lab.test/backup.7z`: Files oracle: libmagic '7-zip archive data'.
- `ef-more1` / `archive_backup_exposed` at `https://ef-more1.lab.test/backup.rar`: Files oracle: libmagic 'RAR archive data'.
- `ef-more1` / `archive_backup_exposed` at `https://ef-more1.lab.test/backup.tar`: Files oracle: libmagic 'POSIX tar archive'.
- `ef-more1` / `database_dump_exposed` at `https://ef-more1.lab.test/dump.sql.gz`: Files oracle: libmagic 'gzip compressed data', a dump with INSERT rows after zcat.
- `ef-more1` / `database_dump_exposed` at `https://ef-more1.lab.test/mysql.sql`: Files oracle: a MySQL dump header with INSERT rows.
- `ef-more1` / `database_file_exposed` at `https://ef-more1.lab.test/database.sqlite`: Files oracle: libmagic 'SQLite 3.x database' with 'database pages 3'.
- `ef-more1` / `deploy_credentials_exposed` at `https://ef-more1.lab.test/.vscode/sftp.json`: Files oracle: VS Code SFTP settings (protocol, host, username, remotePath) read as JSON.
- `ef-more1` / `deploy_credentials_exposed` at `https://ef-more1.lab.test/sftp-config.json`: Files oracle: Sublime SFTP settings (type sftp, host, user, remote_path) read as JSON with comments.
- `ef-more1` / `source_backup_exposed` at `https://ef-more1.lab.test/.wp-config.php.swp`: Files oracle: libmagic 'Vim swap file' holding <?php.
- `ef-more1` / `source_backup_exposed` at `https://ef-more1.lab.test/wp-config.php.orig`: Files oracle: libmagic 'PHP script'.
- `ef-more1` / `vcs_metadata_exposed` at `https://ef-more1.lab.test/.bzr/branch-format`: Files oracle: the Bazaar branch-format line.
- `ef-more1` / `vcs_metadata_exposed` at `https://ef-more1.lab.test/.svn/entries`: Files oracle: a format-10 Subversion entries file with the repository URL.
- `ef-more1` / `vcs_metadata_exposed` at `https://ef-more1.lab.test/CVS/Entries`: Files oracle: every line splits into CVS Entries fields.
- `ef-more2` / `config_file_exposed` at `https://ef-more2.lab.test/.idea/dataSources.xml`: Files oracle: ElementTree, project with the DataSourceManagerImpl component.
- `ef-more2` / `config_file_exposed` at `https://ef-more2.lab.test/Dockerfile`: Files oracle: FROM plus build instructions, line by line.
- `ef-more2` / `config_file_exposed` at `https://ef-more2.lab.test/appsettings.json`: Files oracle: json, a ConnectionStrings object.
- `ef-more2` / `config_file_exposed` at `https://ef-more2.lab.test/config/database.yml`: Files oracle: PyYAML, environments with an adapter.
- `ef-more2` / `config_file_exposed` at `https://ef-more2.lab.test/docker-compose.yml`: Files oracle: PyYAML, services with image entries.
- `ef-more2` / `config_file_exposed` at `https://ef-more2.lab.test/web.config`: Files oracle: ElementTree, <configuration> with connectionStrings and system.webServer.
- `ef-more2` / `log_file_exposed` at `https://ef-more2.lab.test/access.log`: Files oracle: two combined-format lines, timestamps parsed by strptime.
- `ef-more2` / `log_file_exposed` at `https://ef-more2.lab.test/error.log`: Files oracle: two nginx error lines, timestamps parsed by strptime.
- `ef-more2` / `log_file_exposed` at `https://ef-more2.lab.test/error_log`: Files oracle: two Apache error lines, timestamps parsed by strptime.
- `ef-more2` / `log_file_exposed` at `https://ef-more2.lab.test/log/development.log`: Files oracle: two Rails 'Started' lines, timestamps parsed by strptime.
- `ef-more2` / `log_file_exposed` at `https://ef-more2.lab.test/npm-debug.log`: Files oracle: npm's first line and numbered lines.
- `ef-more2` / `log_file_exposed` at `https://ef-more2.lab.test/php_errors.log`: Files oracle: two PHP error-log lines, timestamps parsed by strptime.
- `ef-more2` / `log_file_exposed` at `https://ef-more2.lab.test/storage/logs/laravel.log`: Files oracle: two Laravel lines, timestamps parsed by strptime.
- `ef-more2` / `log_file_exposed` at `https://ef-more2.lab.test/yarn-error.log`: Files oracle: Yarn's Arguments / Yarn version sections.
- `ef-more2` / `phpinfo_exposed` at `https://ef-more2.lab.test/test.php`: Files oracle: the phpinfo() signature.
- `ef-more3` / `api_docs_exposed` at `https://ef-more3.lab.test/openapi.yaml`: Files oracle: PyYAML, openapi 3.0.3 with paths.
- `ef-more3` / `api_docs_exposed` at `https://ef-more3.lab.test/v3/api-docs`: Files oracle: json, openapi 3.0.1.
- `ef-more3` / `ci_config_exposed` at `https://ef-more3.lab.test/.drone.yml`: Files oracle: PyYAML, kind pipeline with steps.
- `ef-more3` / `ci_config_exposed` at `https://ef-more3.lab.test/.github/workflows/ci.yml`: Files oracle: PyYAML, on + jobs with runs-on.
- `ef-more3` / `ci_config_exposed` at `https://ef-more3.lab.test/azure-pipelines.yml`: Files oracle: PyYAML, trigger/pool with steps.
- `ef-more3` / `ci_config_exposed` at `https://ef-more3.lab.test/buildspec.yml`: Files oracle: PyYAML, version 0.2 with phases.
- `ef-more3` / `ci_config_exposed` at `https://ef-more3.lab.test/cloudbuild.yaml`: Files oracle: PyYAML, steps naming a gcr.io builder.
- `ef-more3` / `ide_config_exposed` at `https://ef-more3.lab.test/.idea/workspace.xml`: Files oracle: ElementTree, project with components.
- `ef-phpbak` / `source_backup_exposed` at `https://ef-phpbak.lab.test/wp-config.php.bak`: Files oracle (curl + libmagic, lab run 2026-11-23): /wp-config.php.bak: libmagic 'PHP script, ASCII text'.
- `ef-phpinfo` / `phpinfo_exposed` at `https://ef-phpinfo.lab.test/phpinfo.php`: Files oracle (curl): /phpinfo.php: phpinfo() output signature (<title>phpinfo(), 'PHP Version' and 'Zend Engine').
- `ef-svn` / `vcs_metadata_exposed` at `https://ef-svn.lab.test/.svn/wc.db`: Files oracle (curl + libmagic): /.svn/wc.db: libmagic 'SQLite 3.x database', a Subversion working-copy database.
- `ef-swaggerjson` / `api_docs_exposed` at `https://ef-swaggerjson.lab.test/swagger.json`: Files oracle (curl + JSON): /swagger.json: an OpenAPI 3.0.1 specification (top-level "openapi" version key and "paths").
- `ef-swaggerui` / `api_docs_exposed` at `https://ef-swaggerui.lab.test/swagger-ui.html`: Files oracle (curl): /swagger-ui.html: a Swagger UI HTML page (SwaggerUIBundle bundle marker).
- `juice-shop` / `api_docs_exposed` at `http://juice-shop.lab.test:3000/api-docs`: Files oracle (CI header-truth, curl: /api-docs -> api-doc kind=Swagger UI) and the scanner both confirm juice-shop serves the Swagger-UI API documentation at /api-docs (SwaggerUIBundle marker), content-confirmed and distinct from the SPA shell: a real, documented exposed API-docs UI.
- `leaky` / `cloud_credentials_exposed` at `http://leaky.lab.test/.aws/credentials`: /.aws/credentials is served with an access key pair.
- `leaky` / `env_file_exposed` at `http://leaky.lab.test/.env`: /.env is served (DATABASE_URL, STRIPE_SECRET_KEY, APP_KEY).
- `leaky` / `git_repository_exposed` at `http://leaky.lab.test/.git/HEAD`: /.git/HEAD and /.git/config are served; one Git finding, at HEAD, the first path probed.
- `oa-nginxstatus` / `default_page_exposed` at `http://oa-nginxstatus.lab.test/`: Files oracle (same run): the home page title 'Welcome to nginx!' (nginx's stock page; this target only adds /nginx_status).

