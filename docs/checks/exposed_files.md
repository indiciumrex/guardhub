# Check `exposed_files` — forgotten files a web server hands to anyone

- **Code:** `apps/scanner/internal/checks/exposed_files.go` · tests: `exposed_files_test.go`
- **i18n:** `checks.json` → `exposed_files` (en, tr; the other locales are in the translation queue, §7.5)
- **Module:** ships disabled (migration 0012)
- **Accuracy:** [`docs/accuracy/exposed_files.md`](../accuracy/exposed_files.md) · **Decision record:** [ADR-0007](../adr/0007-phase4a-depth-methodology.md)

## What it detects

| Finding key | Severity | Params | When |
|---|---|---|---|
| `env_file_exposed` | critical | `path`, `secret_count` | a dotenv file at `/.env`, `/.env.local`, `/.env.production` or `/.env.backup` (merged from `exposed_env`, see below) |
| `git_repository_exposed` | high | `path` | the `.git` directory: `HEAD`, else `config`, else `index` (merged from `exposed_env`) |
| `cloud_credentials_exposed` | critical | `path` | `/.aws/credentials` with an `aws_access_key_id` line (merged from `exposed_env`) |
| `database_dump_exposed` | critical | `path` | an SQL dump **with data rows** (`INSERT INTO`, or `COPY … FROM stdin`) after a dump header or `CREATE TABLE`, plain or gzip-compressed |
| `source_backup_exposed` | high | `path` | a backup copy of PHP source whose body starts with `<?php` (served as text, not run) |
| `archive_backup_exposed` | high | `path` | ZIP or gzip magic bytes at a backup-archive path |
| `ds_store_exposed` | low | `path` | the `.DS_Store` signature (`\x00\x00\x00\x01Bud1`) |
| `source_map_exposed` | low | `path`, `source_count` | **owned by [`source_maps`](source_maps.md)**: reported here only while that module does not run in the same scan (`ownership.go`). A same-origin version 3 source map of one of the home page's first 3 same-origin scripts, embedding original source (`sourcesContent`). The map is found by its reference (`SourceMap` / `X-SourceMap` header or `sourceMappingURL` comment) or, when the script has none, at the script's address + `.map`. A map is read up to 16 MiB; a larger one is judged on what was read: `source_count` then ends in `+` (at least that many) |
| `default_page_exposed` | info | `server` | the home page is the stock welcome page of nginx, Apache (Ubuntu, Debian, RHEL family, plain httpd), IIS or Caddy |
| `vcs_metadata_exposed` | high | `path`, `system` | a Subversion working copy (`/.svn/wc.db`, the SQLite signature) or a Mercurial repository (`/.hg/requires`, its format keywords). Git is `git_repository_exposed` above |
| `api_docs_exposed` | low | `path` | an OpenAPI/Swagger specification (its `openapi`/`swagger` JSON version key) or a Swagger-UI / ReDoc HTML page (its bundle marker) |
| `ci_config_exposed` | low | `path` | a CI/CD pipeline file (GitLab, Travis, CircleCI, Jenkins, Bitbucket), each confirmed by keywords unique to that system |
| `phpinfo_exposed` | medium | `path` | the HTML output of `phpinfo()` (its `<title>phpinfo()` title, or "PHP Version" + "Zend Engine") |
| `database_file_exposed` | high | `path` | an SQLite database file: its signature, a valid page size and more than one page in its header (an empty database has only the schema page). The file is never opened |
| `deploy_credentials_exposed` | high | `path`, `tool` | an editor's FTP/SFTP deployment settings (Sublime SFTP, VS Code SFTP, Atom remote-ftp): protocol, host and user fields |
| `config_file_exposed` | medium | `path`, `kind` | `web.config` (a known section under `<configuration>`), a Docker Compose file (`services:` with image/build), a Dockerfile (`FROM` + build instructions), Rails `database.yml` (environments with an `adapter`), .NET `appsettings` (`ConnectionStrings` or `Logging.LogLevel`), JetBrains `dataSources.xml` |
| `log_file_exposed` | medium | `path`, `format` | at least two lines of one log format: Laravel, PHP error log, nginx error log, Apache error log, access log (common/combined), Rails; npm (its first line) and Yarn (its sections) |
| `ide_config_exposed` | low | `path` | a JetBrains project workspace file (`<project version=…>` with components) |

**Secret files (merged from `exposed_env`, migration 0066).** The former `exposed_env` check is
part of this one: [its page](exposed_env.md) still documents the requests (at most 8 plus the
shared baseline), the content signatures and the evidence masking, all unchanged. Single owner:
`exposed_env` is retired into `exposed_files` (check-ids.json `"retired_into"`) and these three
keys keep `exposed_env`'s fingerprints (`"fingerprint_as"`), so diffs, triage and the risk
register carry on across the merge. They are sent **first**, from a share of the scan budget held
for them from the start (`ReservedProbes`, 9 requests), so the bulk path list below, or
`open_admin` before it, can never crowd them out. If none of those first nine requests is
answered, the target is reported unreachable and the bulk list is not sent. Ground truth: the
files oracle reads them its own way (configparser for Git config and AWS credentials, libmagic
for the Git index).

**Severity (ADR-0007 rubric):**

- **critical:** a dump with data is "readable data", the rubric's critical case. Schema-only dumps
  are not reported.
- **high:**
  - Source backups usually carry configuration secrets (wp-config.php: database password, keys).
  - Site archives usually contain the whole site.
  - A served version-control directory lets the whole repository, with its history and any
    secrets ever committed, be reconstructed.
  - All are directly usable by an outsider. GuardHub does not open archives, so it does not claim
    "critical".
- **medium:** `phpinfo()` output exposes the full PHP configuration, absolute paths and server
  environment variables (which sometimes hold secrets).
- **low:** `.DS_Store` reveals file names, source maps reveal front-end source, API documentation
  reveals the endpoint surface, and a CI/CD file reveals the build/deploy pipeline. All help an
  attacker, but none exposes data on its own.
- **info:** a default page is a configuration smell, not a weakness.

## Paths (fixed list, no brute force, no wordlists)

- **Dumps:**
  - `/backup.sql`, `/dump.sql`, `/db.sql`, `/database.sql`;
  - `/backup.sql.gz`, `/db.sql.gz`.
- **Source backups:**
  - `/wp-config.php.bak`, `/wp-config.php~`, `/wp-config.php.save`, `/wp-config.php.old`;
  - `/config.php.bak`;
  - `/index.php.bak`, `/index.php~`.
- **Archives:**
  - `/backup.zip`, `/backup.tar.gz`;
  - `/site.zip`, `/www.zip`.
- **macOS:** `/.DS_Store`.
- **Version control:** `/.svn/wc.db`, `/.hg/requires` (Git is `exposed_env`).
- **API docs:** `/swagger.json`, `/openapi.json`, `/api-docs`, `/swagger-ui.html`.
- **CI/CD:** `/.gitlab-ci.yml`, `/.travis.yml`, `/.circleci/config.yml`, `/Jenkinsfile`,
  `/bitbucket-pipelines.yml`.
- **Runtime info:** `/phpinfo.php`, `/info.php`. (Apache `/server-status` and `/server-info`
  stay with `open_admin`'s `server_status_exposed`.)
- **Second list** (`exposed_files_more.go`, 68 paths, read after everything above, highest severity first):
  - dumps `/mysql.sql`, `/data.sql`, `/site.sql`, `/wordpress.sql`, `/backup/db.sql`, `/dump.sql.gz`, `/database.sql.gz`;
  - SQLite `/database.sqlite`, `/database/database.sqlite`, `/db.sqlite`, `/db.sqlite3`, `/database.db`;
  - deployment settings `/sftp-config.json`, `/.vscode/sftp.json`, `/.ftpconfig`;
  - PHP backups `/wp-config.php.orig`, `/wp-config.bak`, `/wp-config.txt`, `/config.php~`,
    `/configuration.php.bak`, `/configuration.php~`, `/sites/default/settings.php.bak`, and the Vim swap files
    `/.wp-config.php.swp`, `/.config.php.swp` (the `b0VIM ` header with `<?php` inside);
  - archives `/backup.tar`, `/backup.tgz`, `/backup.rar`, `/backup.7z`, `/site.tar.gz`, `/html.zip`,
    `/public_html.zip`, `/web.zip` (ZIP, gzip, tar, RAR, 7-Zip signatures);
  - version control `/.bzr/branch-format` (Bazaar), `/.svn/entries` (Subversion before 1.7), `/CVS/Entries`;
  - configuration `/web.config`, `/docker-compose.yml`, `/docker-compose.yaml`, `/docker-compose.prod.yml`,
    `/Dockerfile`, `/config/database.yml`, `/appsettings.json`, `/appsettings.Production.json`, `/.idea/dataSources.xml`;
  - logs `/storage/logs/laravel.log`, `/error.log`, `/error_log`, `/logs/error.log`, `/php_errors.log`,
    `/debug.log`, `/access.log`, `/log/development.log`, `/npm-debug.log`, `/yarn-error.log` (the first 64 KiB);
  - phpinfo `/php_info.php`, `/test.php`, `/i.php`;
  - API docs `/v2/api-docs`, `/v3/api-docs`, `/swagger/v1/swagger.json`, `/api/swagger.json`, `/openapi.yaml`
    (OpenAPI/Swagger YAML: the version key and `paths:`);
  - CI/CD `/azure-pipelines.yml`, `/.drone.yml`, `/buildspec.yml`, `/cloudbuild.yaml`, `/.github/workflows/ci.yml`;
  - IDE `/.idea/workspace.xml`.
- **Also read:** `/`, which is shared with other checks, and up to 3 scripts and their maps.
- **Size of the list:** 99 fixed paths. The per-scan budget (220, unchanged) leaves about 110 requests for this
  check on a typical site, so the list was sized to fit; on a site where other checks need more, the second
  list's tail (its lowest-severity paths) is what stops early.

Bodies are read up to the probe's 256 KiB cap; every GET is cached and shared with the other
checks of the scan (one per-scan request budget).

## How it works

Every hit is confirmed by the **content**, never by the status code alone. It must be HTTP 200,
not a cross-host redirect, and not byte-identical to the site's answer for a path that cannot
exist (soft-404 baseline shared with `exposed_env`).

Evidence never holds file contents:

- **dumps:** the table names and the number of INSERT lines;
- **PHP:** the names of `define()`d constants, never their values;
- **archives:** the signature and the size;
- **source maps:** the source file names.

## Not reported (false-positive discipline)

- **Schema-only dumps** (no data), and gzip files at dump paths that do not decompress to a dump.
- **A `.php.bak` that the server runs.** Its output is not source.
- **Source maps without `sourcesContent`.** File names alone are not reported. Neither are maps on
  another host and inline `data:` maps.
- **A map over 16 MiB whose `sourcesContent` lies beyond the first 16 MiB**, and an embedded source cut off by the read after fewer than 16 characters: what was
  read does not prove embedded source, so nothing is claimed. A known gap, not a false positive:
  common bundlers (webpack, esbuild, Vite) write `sourcesContent` before `names`.
- **A `<script>.map` guess that returns the site's catch-all page** (single-page app): it equals the
  soft-404 baseline and is not JSON.
- **A `swagger.json` / CI / phpinfo / VCS path that returns the site's HTML** (a SPA shell or a
  custom page): the content signature fails, so nothing is reported even though it is a 200 that
  differs from the soft-404 baseline.
- **API specifications that are not OpenAPI/Swagger, and Swagger-UI pages without the bundle
  marker. CI YAML without the system's own keywords. Pages that merely mention PHP.**
- **Anything a catch-all (single-page app) returns for every path.**
- **Second-list look-alikes:** a one-page (empty) SQLite file or a page size that is not a power of two;
  SFTP settings without a user or protocol; a Vim swap file without PHP; a `.svn/entries` of 1.7+ (`12`: the
  working-copy database is the proof); `<configuration>` without a known section; YAML without the format's
  keys; a single log line, or lines of two different formats; npm lines without npm's first line.
- **`.env`, `.git` (HEAD/config/index), AWS credentials and directory listings.** These stay with
  `exposed_env` and `info_leak`; `server-status`/`server-info` stay with `open_admin`.

## Validation

**Lab targets** (`ef-*`, `nginx/ef.conf`): `clean`'s headers and TLS, with content generated at lab
start by `test_corpus/ef-init.sh`.

- **Generated at start, not committed:** `.gitignore` excludes `.DS_Store`, and dumps and archives
  are binary.
- **The default page is genuine:** `ef-default` serves the nginx image's own stock page.
  New classes have their own `ef-*` targets: `ef-svn`, `ef-hg` (version control); `ef-swaggerjson`,
  `ef-swaggerui` (API docs); `ef-gitlabci`, `ef-jenkins` (CI/CD); `ef-phpinfo` (phpinfo). Two more
  targets prove the adjacent extensions: `ef-gitindex` (`exposed_env` git index) and `ef-serverinfo`
  (`open_admin` Apache mod_info).

- **Negatives:**
  - `ef-schema`: a schema-only dump;
  - `ef-phprun`: an executed `.php.bak`;
  - `ef-mapnames`: a map without sources;
  - `ef-apishell`: every forgotten-file path answers the site HTML (a distinct 200, not the
    baseline), so only content-confirmation keeps each new class from firing;
  - `clean`.

**Independent truth:** `test_corpus/oracles/files/oracle_files.py`, run by `oracles/headers/run.sh`
in CI's `header-truth` job on every site target (third-party apps one at a time):

- **Fetching:** curl, following at most 3 same-host redirects (the documented rule; never a cross-host one).
- **File types:** libmagic (`file`): "PHP script", "gzip compressed data", "Zip archive data",
  "Apple Desktop Services Store", "SQLite 3.x database" (Subversion `wc.db`).
- **Dumps:** a dump header plus data rows, after zcat.
- **Source maps:** found with Python's HTML parser on the home page (reference comment, or the
  script's address + `.map` without one), then the map's JSON read whole (up to 16 MiB, never capped
  like the scanner's read).
- **Second list:** judged its own way, without the scanner's patterns: libmagic for SQLite (its
  "database pages" count), tar, RAR, 7-Zip and Vim swap files; PyYAML for Compose, Rails, OpenAPI YAML and
  the CI files; ElementTree for web.config and the JetBrains files; `json` for appsettings and the editor
  settings (Sublime's comments stripped); every log line's timestamp parsed with `datetime.strptime`. Lab
  targets `ef-more1` (critical/high), `ef-more2` (medium), `ef-more3` (low), and `ef-morelook` (look-alikes at
  the same paths, negative); `ef-apishell` answers the site HTML at the new paths too.
- **Version control / API docs / CI / phpinfo:** the same content signatures the check uses, written
  independently (Mercurial format keywords; the OpenAPI/Swagger version key or a UI bundle marker;
  per-system CI keywords; the phpinfo title / "PHP Version" + "Zend Engine").

`compare.py` fails the job on any manifest mismatch.

## Budget sharing (bulk prober)

This check guesses a long path list, so it is a **bulk prober** (`checks.BulkProber`). A scan
runs it after every other check and lets it spend only the part of the per-scan request budget
that no other check still needs: 16 requests stay held for each other check until that check
finishes. When the budget runs out first, the check stops early and is reported **done** with
what it found so far, not failed, and the checks after it are not starved. The scan budget
itself does not change.
