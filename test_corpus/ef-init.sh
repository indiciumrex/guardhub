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
         svn hg swaggerjson swaggerui gitlabci jenkins phpinfo gitindex serverinfo apishell; do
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

# ---- git index: the "DIRC" + version 2 signature (git stays with exposed_env) ----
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

chmod -R a+rX "$d"
touch "$d/.done"
