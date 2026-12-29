#!/bin/sh
# exposed_files targets' content (ef-*.lab.test), generated at lab start into the `ef` volume:
# .DS_Store files are ignored by .gitignore, and archives/dumps are binary, so nothing here is
# committed. Runs in the nginx image itself, whose stock welcome page ef-default serves as is.
# Every target gets clean's home page, then exactly one extra file (or a different home page).
set -eu
d=/srv/ef
[ -f "$d/.done" ] && exit 0
for t in dump dumpgz phpbak archive dsstore sourcemap default schema phprun mapnames \
         mapbig mapguess mapguessnames mapspa mapmany mapinline mapcss mapneg \
         svn hg swaggerjson swaggerui gitlabci jenkins phpinfo gitindex serverinfo apishell \
         more1 more2 more3 morelook; do
  mkdir -p "$d/$t"
  cp /site/index.html "$d/$t/index.html"
done

cat > "$d/dump/backup.sql" <<'SQL'
-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)
--
-- Host: localhost    Database: shop
CREATE TABLE `customers` (
  `id` int NOT NULL AUTO_INCREMENT,
  `email` varchar(255) NOT NULL,
  PRIMARY KEY (`id`)
);
INSERT INTO `customers` VALUES (1,'alice@example.test'),(2,'bob@example.test');
SQL

cat <<'SQL' | gzip -9 > "$d/dumpgz/db.sql.gz"
-- PostgreSQL database dump

CREATE TABLE public.orders (
    id integer NOT NULL,
    total numeric
);

COPY public.orders (id, total) FROM stdin;
1	19.90
2	5.00
\.
SQL

cat > "$d/phpbak/wp-config.php.bak" <<'PHP'
<?php
/** WordPress base configuration (lab fixture) */
define( 'DB_NAME', 'wordpress' );
define( 'DB_USER', 'wp' );
define( 'DB_PASSWORD', 'lab-not-a-secret' );
define( 'DB_HOST', 'localhost' );
$table_prefix = 'wp_';
PHP

mkdir -p /tmp/site
cp /site/index.html /tmp/site/
tar -C /tmp -czf "$d/archive/backup.tar.gz" site

# .DS_Store: the buddy-allocator header ("\0\0\0\1Bud1") as Finder writes it, then padding
printf '\000\000\000\001Bud1\000\000\020\000\000\000\010\000\000\000\020\000\000\000\000\000' > "$d/dsstore/.DS_Store"
head -c 4096 /dev/zero >> "$d/dsstore/.DS_Store"

for t in sourcemap mapnames; do
  cat > "$d/$t/index.html" <<'HTML'
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>GuardHub lab</title></head><body><h1>Lab</h1><script src="/static/app.js"></script></body></html>
HTML
  mkdir -p "$d/$t/static"
  printf 'function a(){return 1}a();\n//# sourceMappingURL=app.js.map\n' > "$d/$t/static/app.js"
done
cat > "$d/sourcemap/static/app.js.map" <<'MAP'
{"version":3,"file":"app.js","sources":["../src/app.ts","../src/api.ts"],"sourcesContent":["export function a(): number { return 1 }\n","export const API = \"/api\"\n"],"names":["a"],"mappings":"AAAA"}
MAP
cat > "$d/mapnames/static/app.js.map" <<'MAP'
{"version":3,"file":"app.js","sources":["../src/app.ts"],"names":["a"],"mappings":"AAAA"}
MAP

# source maps, deeper (docs/checks/source_maps.md): a map larger than a page (the 256 KiB read)
# whose first embedded source alone exceeds it; maps found without a reference (script + ".map");
# a single-page app answering every path, *.map included, with its home page
for t in mapbig mapguess mapguessnames mapspa; do
  cat > "$d/$t/index.html" <<'HTML'
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>GuardHub lab</title></head><body><h1>Lab</h1><script src="/static/app.js"></script></body></html>
HTML
  mkdir -p "$d/$t/static"
  printf 'function a(){return 1}a();\n' > "$d/$t/static/app.js"
done
printf '//# sourceMappingURL=app.js.map\n' >> "$d/mapbig/static/app.js"
{
  printf '{"version":3,"file":"app.js","sources":["../src/app.ts","../src/util.ts"],"sourcesContent":["'
  i=0; while [ $i -lt 20000 ]; do printf 'export const x = 1;\\n'; i=$((i+1)); done
  printf '","export const u = 2\\n"],"names":["a"],"mappings":"AAAA"}\n'
} > "$d/mapbig/static/app.js.map"
cat > "$d/mapguess/static/app.js.map" <<'MAP'
{"version":3,"file":"app.js","sources":["../src/app.ts"],"sourcesContent":["export function a(): number { return 1 }\n"],"names":["a"],"mappings":"AAAA"}
MAP
cat > "$d/mapguessnames/static/app.js.map" <<'MAP'
{"version":3,"file":"app.js","sources":["../src/app.ts"],"names":["a"],"mappings":"AAAA"}
MAP

# source_maps' reach (docs/checks/source_maps.md): the first 5 scripts and 2 stylesheets, inline
# data: maps; the base64 below is the JSON shown beside it, precomputed (no base64 tool needed)
H='<!doctype html><html lang="en"><head><meta charset="utf-8"><title>GuardHub lab</title>'
for t in mapmany mapinline mapcss mapneg; do mkdir -p "$d/$t/static"; done
printf '%s</head><body><h1>Lab</h1>' "$H" > "$d/mapmany/index.html"
for n in 1 2 3 4 5 6; do
  printf '<script src="/static/%s.js"></script>' "$n" >> "$d/mapmany/index.html"
  printf 'function f%s(){return %s}f%s();\n' "$n" "$n" "$n" > "$d/mapmany/static/$n.js"
done
printf '</body></html>\n' >> "$d/mapmany/index.html"
for n in 5 6; do
  printf '//# sourceMappingURL=%s.js.map\n' "$n" >> "$d/mapmany/static/$n.js"
  cat > "$d/mapmany/static/$n.js.map" <<'MAP'
{"version":3,"file":"app.js","sources":["../src/app.ts"],"sourcesContent":["export function a(): number { return 1 }\n"],"names":["a"],"mappings":"AAAA"}
MAP
done
printf '%s</head><body><h1>Lab</h1><script src="/static/app.js"></script></body></html>\n' "$H" > "$d/mapinline/index.html"
# inline map: {"version":3,"file":"app.js","sources":["../src/app.ts"],"sourcesContent":["export function a(): number { return 1 }\n"],"names":["a"],"mappings":"AAAA"}
printf 'function a(){return 1}a();\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,eyJ2ZXJzaW9uIjozLCJmaWxlIjoiYXBwLmpzIiwic291cmNlcyI6WyIuLi9zcmMvYXBwLnRzIl0sInNvdXJjZXNDb250ZW50IjpbImV4cG9ydCBmdW5jdGlvbiBhKCk6IG51bWJlciB7IHJldHVybiAxIH1cbiJdLCJuYW1lcyI6WyJhIl0sIm1hcHBpbmdzIjoiQUFBQSJ9\n' > "$d/mapinline/static/app.js"
printf '%s<link rel="stylesheet" href="/static/app.css"></head><body><h1>Lab</h1></body></html>\n' "$H" > "$d/mapcss/index.html"
printf 'h1{color:#123456}\n/*# sourceMappingURL=app.css.map */\n' > "$d/mapcss/static/app.css"
cat > "$d/mapcss/static/app.css.map" <<'MAP'
{"version":3,"file":"app.css","sources":["../src/app.scss"],"sourcesContent":["$brand: #123456;\nh1 { color: $brand }\n"],"names":[],"mappings":"AAAA"}
MAP
printf '%s<link rel="stylesheet" href="/static/app.css"></head><body><h1>Lab</h1><script src="/static/app.js"></script></body></html>\n' "$H" > "$d/mapneg/index.html"
# inline map: {"version":3,"file":"app.js","sources":["../src/app.ts"],"names":["a"],"mappings":"AAAA"}
printf 'function a(){return 1}a();\n//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozLCJmaWxlIjoiYXBwLmpzIiwic291cmNlcyI6WyIuLi9zcmMvYXBwLnRzIl0sIm5hbWVzIjpbImEiXSwibWFwcGluZ3MiOiJBQUFBIn0=\n' > "$d/mapneg/static/app.js"
printf 'h1{color:#123456}\n/*# sourceMappingURL=app.css.map */\n' > "$d/mapneg/static/app.css"
cat > "$d/mapneg/static/app.css.map" <<'MAP'
{"version":3,"file":"app.css","sources":["../src/app.scss"],"names":[],"mappings":"AAAA"}
MAP

cp /usr/share/nginx/html/index.html "$d/default/index.html"

cat > "$d/schema/dump.sql" <<'SQL'
-- MySQL dump 10.13
--
CREATE TABLE `customers` (
  `id` int NOT NULL
);
SQL

cat > "$d/phprun/index.php.bak" <<'HTML'
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Shop</title></head><body><p>Rendered by PHP</p></body></html>
HTML

# ---- version control (svn working copy db, mercurial requires) ----
mkdir -p "$d/svn/.svn"
# SQLite 3 signature ("SQLite format 3\0") + a page of a throwaway db body
printf 'SQLite format 3\000' > "$d/svn/.svn/wc.db"
printf 'REPOSITORY NODES WCROOT (lab fixture, not a real working copy)\n' >> "$d/svn/.svn/wc.db"
head -c 1024 /dev/zero >> "$d/svn/.svn/wc.db"
mkdir -p "$d/hg/.hg"
cat > "$d/hg/.hg/requires" <<'HG'
revlogv1
dotencode
fncache
generaldelta
sparserevlog
store
HG

# ---- git index: the "DIRC" + version 2 signature (the secret files of exposed_files) ----
mkdir -p "$d/gitindex/.git"
printf 'DIRC\000\000\000\002\000\000\000\003' > "$d/gitindex/.git/index"
head -c 256 /dev/zero >> "$d/gitindex/.git/index"

# ---- API documentation (OpenAPI JSON spec, Swagger UI page) ----
cat > "$d/swaggerjson/swagger.json" <<'JSON'
{"openapi":"3.0.1","info":{"title":"Shop API","version":"1.0.0"},"paths":{"/orders":{"get":{"summary":"List orders"}},"/admin/users":{"get":{"summary":"List users"}}}}
JSON
cat > "$d/swaggerui/swagger-ui.html" <<'HTML'
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Swagger UI</title><link rel="stylesheet" href="./swagger-ui.css"></head><body><div id="swagger-ui"></div><script src="./swagger-ui-bundle.js"></script><script>window.ui = SwaggerUIBundle({url:"/swagger.json",dom_id:"#swagger-ui"})</script></body></html>
HTML

# ---- CI/CD pipeline configuration (GitLab, Jenkins) ----
cat > "$d/gitlabci/.gitlab-ci.yml" <<'YML'
stages:
  - build
  - deploy
variables:
  DEPLOY_HOST: internal-deploy.example.test
build-job:
  stage: build
  image: node:20
  script:
    - npm ci
    - npm run build
deploy-job:
  stage: deploy
  script:
    - rsync -a dist/ "$DEPLOY_HOST:/var/www"
YML
cat > "$d/jenkins/Jenkinsfile" <<'GROOVY'
pipeline {
  agent any
  stages {
    stage('Build') {
      steps { sh 'make build' }
    }
    stage('Deploy') {
      steps { sh 'make deploy' }
    }
  }
}
GROOVY

# ---- phpinfo() output ----
cat > "$d/phpinfo/phpinfo.php" <<'HTML'
<!doctype html><html><head><title>phpinfo()</title></head><body>
<h1 class="p">PHP Version 8.3.6</h1>
<table><tr><td class="e">System</td><td class="v">Linux lab 6.1 x86_64</td></tr>
<tr><td class="e">Loaded Configuration File</td><td class="v">/etc/php/8.3/apache2/php.ini</td></tr>
<tr><td class="e">Zend Engine</td><td class="v">v4.3.6</td></tr></table>
</body></html>
HTML

# ---- Apache mod_info page (open_admin: server_status_exposed) ----
cat > "$d/serverinfo/server-info" <<'HTML'
<!doctype html><html><head><title>Server Information</title></head><body>
<h1>Apache Server Information</h1>
<dl><dt><a href="#modules">Loaded Modules</a></dt><dt>Server Settings</dt></dl>
<h2>Server Settings</h2><p>Server Version: Apache/2.4.58 (Unix)</p></body></html>
HTML

# ---- clean lookalikes (ef-apishell): every forgotten-file path answers the site's
# HTML (a distinct 200, not the soft-404 baseline), so only content-confirmation
# keeps each class from firing. None carries its file's content signature. ----
for f in swagger.json openapi.json swagger-ui.html .gitlab-ci.yml Jenkinsfile bitbucket-pipelines.yml phpinfo.php info.php; do
  cp /site/index.html "$d/apishell/$f"
done
mkdir -p "$d/apishell/.svn" "$d/apishell/.hg"
cp /site/index.html "$d/apishell/.svn/wc.db"
cp /site/index.html "$d/apishell/.hg/requires"
# the second list's paths too
for f in mysql.sql database.sqlite sftp-config.json .ftpconfig wp-config.bak backup.tar backup.rar \
         web.config docker-compose.yml Dockerfile appsettings.json error.log access.log error_log \
         npm-debug.log yarn-error.log test.php openapi.yaml azure-pipelines.yml .drone.yml buildspec.yml \
         cloudbuild.yaml; do
  cp /site/index.html "$d/apishell/$f"
done
mkdir -p "$d/apishell/.bzr" "$d/apishell/CVS" "$d/apishell/.idea" "$d/apishell/storage/logs" "$d/apishell/v3"
for f in .bzr/branch-format CVS/Entries .idea/workspace.xml .idea/dataSources.xml storage/logs/laravel.log v3/api-docs; do
  cp /site/index.html "$d/apishell/$f"
done

# ---- second path list (exposed_files_more.go): ef-more1 critical/high, ef-more2 medium,
# ef-more3 low, ef-morelook look-alikes at the same paths (negative) ----
m1="$d/more1"; m2="$d/more2"; m3="$d/more3"; lk="$d/morelook"
cat > "$m1/mysql.sql" <<'SQL'
-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)
CREATE TABLE `orders` (
  `id` int NOT NULL,
  `total` decimal(10,2)
);
INSERT INTO `orders` VALUES (1,19.90),(2,5.00);
SQL
gzip -9 -c "$m1/mysql.sql" > "$m1/dump.sql.gz"
# SQLite 3 header (4096-byte pages, 3 pages) + the pages; a lab fixture, never opened by the scanner
{ printf 'SQLite format 3\000\020\000\001\001\000\100\040\040\000\000\000\001\000\000\000\003'
  head -c 12256 /dev/zero; } > "$m1/database.sqlite"
cat > "$m1/sftp-config.json" <<'JSON'
{
    // The tab key will cycle through the settings when first created
    "type": "sftp",
    "save_before_upload": true,
    "upload_on_save": false,
    "host": "deploy.lab.test",
    "user": "deploy",
    "password": "lab-not-a-secret",
    "remote_path": "/var/www/shop/",
    "connect_timeout": 30,
}
JSON
mkdir -p "$m1/.vscode"
cat > "$m1/.vscode/sftp.json" <<'JSON'
{"name": "Lab shop", "host": "deploy.lab.test", "protocol": "sftp", "port": 22, "username": "deploy", "remotePath": "/var/www/shop", "uploadOnSave": true}
JSON
cat > "$m1/wp-config.php.orig" <<'PHP'
<?php
define( 'DB_NAME', 'shop' );
define( 'DB_USER', 'shop' );
define( 'DB_PASSWORD', 'lab-not-a-secret' );
PHP
{ printf 'b0VIM 8.2\000\000\000\000\020\000\000'; head -c 1008 /dev/zero
  printf "<?php\ndefine( 'AUTH_KEY', 'lab-not-a-secret' );\n"; } > "$m1/.wp-config.php.swp"
mkdir -p "$d/tarsrc/site" && cp /site/index.html "$d/tarsrc/site/index.html"
tar -cf "$m1/backup.tar" -C "$d/tarsrc" site && rm -rf "$d/tarsrc"
{ printf '7z\274\257\047\034\000\004'; head -c 24 /dev/zero; } > "$m1/backup.7z"
{ printf 'Rar!\032\007\000\317\220\163\000\000\015\000\000\000\000\000\000\000'; head -c 32 /dev/zero; } > "$m1/backup.rar"
mkdir -p "$m1/.bzr" "$m1/CVS" "$m1/.svn"
printf 'Bazaar-NG meta directory, format 1\n' > "$m1/.bzr/branch-format"
printf '/index.php/1.4/Mon Dec  1 10:00:01 2026//\n/config.php/1.2/Mon Dec  1 10:00:01 2026//\nD/includes////\n' > "$m1/CVS/Entries"
printf '10\n\ndir\n42\nhttps://svn.lab.test/shop/trunk\nhttps://svn.lab.test/shop\n\n\n\n2026-12-01T10:00:01.000000Z\n42\nlab\n' > "$m1/.svn/entries"

cat > "$m2/web.config" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="Shop" connectionString="Server=db.lab.test;Database=shop;User Id=shop;Password=lab-not-a-secret" />
  </connectionStrings>
  <system.webServer>
    <defaultDocument><files><add value="index.html" /></files></defaultDocument>
  </system.webServer>
</configuration>
XML
cat > "$m2/docker-compose.yml" <<'YML'
services:
  web:
    image: nginx:1.27-alpine
    ports: ["443:443"]
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: lab-not-a-secret
YML
cat > "$m2/Dockerfile" <<'DF'
# shop image
FROM node:20-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
EXPOSE 3000
CMD ["node", "server.js"]
DF
mkdir -p "$m2/config" "$m2/.idea" "$m2/storage/logs" "$m2/log"
cat > "$m2/config/database.yml" <<'YML'
default: &default
  adapter: postgresql
  encoding: unicode
  pool: 5
production:
  <<: *default
  database: shop_production
  username: shop
  password: lab-not-a-secret
YML
cat > "$m2/appsettings.json" <<'JSON'
{"ConnectionStrings": {"Shop": "Server=db.lab.test;Database=shop;User Id=shop;Password=lab-not-a-secret"}, "Logging": {"LogLevel": {"Default": "Information"}}, "AllowedHosts": "*"}
JSON
cat > "$m2/.idea/dataSources.xml" <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<project version="4">
  <component name="DataSourceManagerImpl" format="xml" multifile-model="true">
    <data-source source="LOCAL" name="shop@db.lab.test" uuid="0b6a3c2e-0000-4000-8000-000000000001">
      <driver-ref>postgresql</driver-ref>
      <jdbc-url>jdbc:postgresql://db.lab.test:5432/shop</jdbc-url>
    </data-source>
  </component>
</project>
XML
cat > "$m2/storage/logs/laravel.log" <<'LOG'
[2026-12-01 10:00:01] production.ERROR: SQLSTATE[HY000] [2002] Connection refused (SQL: select * from `users`) {"exception":"[object] (Illuminate\\Database\\QueryException(code: 2002))"}
#0 /var/www/shop/vendor/laravel/framework/src/Illuminate/Database/Connection.php(760)
[2026-12-01 10:05:09] production.INFO: Queue worker started
LOG
cat > "$m2/error.log" <<'LOG'
2026/12/01 10:00:01 [error] 29#29: *1 open() "/usr/share/nginx/html/favicon.ico" failed (2: No such file or directory), client: 10.0.0.1, server: shop, request: "GET /favicon.ico HTTP/1.1"
2026/12/01 10:00:02 [warn] 29#29: *2 an upstream response is buffered to a temporary file
LOG
cat > "$m2/error_log" <<'LOG'
[Mon Dec 01 10:00:01.123456 2026] [core:error] [pid 12:tid 140] [client 10.0.0.1:50000] AH00126: Invalid URI in request GET /%%% HTTP/1.1
[Mon Dec 01 10:01:00.000001 2026] [mpm_event:notice] [pid 1:tid 140] AH00489: Apache/2.4.62 (Unix) configured -- resuming normal operations
LOG
cat > "$m2/php_errors.log" <<'LOG'
[01-Dec-2026 10:00:01 UTC] PHP Warning:  Undefined variable $cart in /var/www/shop/checkout.php on line 31
[01-Dec-2026 10:00:02 UTC] PHP Fatal error:  Uncaught Error: Call to undefined function mysql_connect() in /var/www/shop/db.php:4
LOG
cat > "$m2/access.log" <<'LOG'
10.0.0.1 - - [01/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 512 "-" "curl/8.5.0"
10.0.0.2 - - [01/Dec/2026:10:00:02 +0000] "POST /login HTTP/1.1" 302 - "https://shop.lab.test/" "Mozilla/5.0"
LOG
cat > "$m2/log/development.log" <<'LOG'
Started GET "/" for 10.0.0.1 at 2026-12-01 10:00:01 +0000
Processing by HomeController#index as HTML
Completed 200 OK in 12ms (Views: 9.1ms | ActiveRecord: 1.2ms)
Started POST "/session" for 10.0.0.2 at 2026-12-01 10:00:02 +0000
LOG
cat > "$m2/npm-debug.log" <<'LOG'
0 info it worked if it ends with ok
1 verbose cli [ '/usr/local/bin/node', '/usr/local/bin/npm', 'install' ]
2 info using npm@6.14.18
3 info using node@v14.21.3
LOG
cat > "$m2/yarn-error.log" <<'LOG'
Arguments: 
  /usr/local/bin/node /opt/yarn-v1.22.22/bin/yarn.js install

PATH: 
  /usr/local/bin:/usr/bin:/bin

Yarn version: 
  1.22.22

Node version: 
  20.11.1
LOG
cp "$d/phpinfo/phpinfo.php" "$m2/test.php"

cat > "$m3/openapi.yaml" <<'YML'
openapi: 3.0.3
info:
  title: Shop API
  version: "1.0.0"
paths:
  /orders:
    get:
      summary: List orders
YML
mkdir -p "$m3/v3" "$m3/.github/workflows" "$m3/.idea"
printf '{"openapi":"3.0.1","info":{"title":"Shop API","version":"v0"},"servers":[{"url":"https://ef-more3.lab.test"}],"paths":{"/orders":{"get":{"operationId":"list"}}}}\n' > "$m3/v3/api-docs"
cat > "$m3/azure-pipelines.yml" <<'YML'
trigger:
  - main
pool:
  vmImage: ubuntu-latest
steps:
  - script: npm ci && npm run build
    displayName: Build
YML
cat > "$m3/.drone.yml" <<'YML'
kind: pipeline
type: docker
name: default
steps:
  - name: build
    image: node:20
    commands:
      - npm ci
YML
cat > "$m3/buildspec.yml" <<'YML'
version: 0.2
phases:
  build:
    commands:
      - npm ci
      - npm run build
YML
cat > "$m3/cloudbuild.yaml" <<'YML'
steps:
  - name: gcr.io/cloud-builders/docker
    args: ['build', '-t', 'shop', '.']
YML
cat > "$m3/.github/workflows/ci.yml" <<'YML'
name: ci
on:
  push:
    branches: [main]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm ci
YML
cat > "$m3/.idea/workspace.xml" <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<project version="4">
  <component name="ChangeListManager">
    <list default="true" id="1" name="Changes" comment="" />
  </component>
  <component name="ProjectId" id="lab" />
</project>
XML

# look-alikes: the same paths, each close to its format but not it
mkdir -p "$lk/.vscode" "$lk/.bzr" "$lk/CVS" "$lk/.svn" "$lk/config" "$lk/.idea" "$lk/storage/logs" "$lk/log" "$lk/v3" "$lk/.github/workflows"
printf -- '-- MySQL dump 10.13\nCREATE TABLE `orders` (`id` int);\n' > "$lk/mysql.sql"
{ printf 'SQLite format 3\000\020\000\001\001\000\100\040\040\000\000\000\001\000\000\000\001'; head -c 4064 /dev/zero; } > "$lk/database.sqlite"
printf '{"type": "sftp", "host": "deploy.lab.test"}\n' > "$lk/sftp-config.json"
cp /site/index.html "$lk/.vscode/sftp.json"
printf 'This page explains <?php tags.\n' > "$lk/wp-config.php.orig"
{ printf 'b0VIM 8.2\000\000\000\000'; printf 'plain notes, no source\n'; } > "$lk/.wp-config.php.swp"
printf '7z archives are coming soon\n' > "$lk/backup.7z"
cp /site/index.html "$lk/backup.tar"
printf 'Bazaar is a version control system.\n' > "$lk/.bzr/branch-format"
printf 'Entries\nsee the manual\n' > "$lk/CVS/Entries"
printf '12\n' > "$lk/.svn/entries"
printf '<configuration>\n</configuration>\n' > "$lk/web.config"
printf '# Compose\nservices: see the docs\n' > "$lk/docker-compose.yml"
printf 'FROM here on, read the docs.\n' > "$lk/Dockerfile"
printf 'production:\n  database: shop\n' > "$lk/config/database.yml"
printf '{"Logging": {}}\n' > "$lk/appsettings.json"
cp /site/index.html "$lk/.idea/dataSources.xml"
printf 'Laravel logs are written here.\n' > "$lk/storage/logs/laravel.log"
printf '2026/12/01 10:00:01 [error] 29#29: *1 a single line\n' > "$lk/error.log"
cp /site/index.html "$lk/access.log"
printf 'Started GET "/" once\n' > "$lk/log/development.log"
printf '1 verbose cli x\n2 info using npm\n' > "$lk/npm-debug.log"
printf 'Yarn version: 1.22\n' > "$lk/yarn-error.log"
printf '<!doctype html><p>PHP Version page</p>\n' > "$lk/test.php"
printf 'openapi: 3.0.3\ninfo:\n  title: x\n' > "$lk/openapi.yaml"
printf '{"openapi": "4.x"}\n' > "$lk/v3/api-docs"
printf 'kind: secret\nname: x\n' > "$lk/.drone.yml"
printf 'version: 1\nphases:\n' > "$lk/buildspec.yml"
printf 'name: ci\non: push\n' > "$lk/.github/workflows/ci.yml"
cp /site/index.html "$lk/.idea/workspace.xml"

chmod -R a+rX "$d"
touch "$d/.done"
