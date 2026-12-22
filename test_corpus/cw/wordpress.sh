#!/bin/bash
# cms_exposure lab: a real, installed WordPress. The image only copies the files; the install below is
# WordPress' own wp_install(), run until the database answers. Lab network only, throwaway login.
#   CW_SITE=<host>   CW_CLOSED=1 (hide the version and the user list)
#   CW_PLUGINS="<slug>:<version>:<readme Stable tag> ..." lab copies of plugins under their real slugs: a
#   header with the version, one script WordPress loads with it as ?ver=, and a readme.txt (the Stable tag
#   may lag the version, as a careless release does). truth.php lets the cms oracle ask WordPress itself.
set -eu
docker-entrypoint.sh apache2 -v >/dev/null 2>&1 || true # copies WordPress and writes wp-config.php
cd /var/www/html
mkdir -p wp-content/mu-plugins
[ -z "${CW_CLOSED:-}" ] || cp /cw/closed.php wp-content/mu-plugins/
[ -z "${CW_NOTICE:-}" ] || cp /cw/notice.php wp-content/mu-plugins/
cp /cw/truth.php wp-content/mu-plugins/
for spec in ${CW_PLUGINS:-}; do
  IFS=: read -r slug version tag <<<"$spec"
  mkdir -p "wp-content/plugins/$slug"
  printf '<?php\n/*\nPlugin Name: Lab copy of %s\nVersion: %s\nLicense: GPLv2 or later\n*/\nadd_action('"'"'wp_enqueue_scripts'"'"', function () {\n    wp_enqueue_script('"'"'lab-%s'"'"', plugins_url('"'"'lab.js'"'"', __FILE__), [], '"'"'%s'"'"');\n});\n' \
    "$slug" "$version" "$slug" "$version" >"wp-content/plugins/$slug/$slug.php"
  printf '/* lab copy of %s */\n' "$slug" >"wp-content/plugins/$slug/lab.js"
  printf '=== Lab copy of %s ===\nContributors: lab\nRequires at least: 5.0\nStable tag: %s\nLicense: GPLv2 or later\n\nA lab plugin.\n\n== Changelog ==\n\n= %s =\n* Lab release.\n' \
    "$slug" "$tag" "$tag" >"wp-content/plugins/$slug/readme.txt"
done
chown -R www-data:www-data wp-content
# WordPress exits 0 even when it cannot reach its database: only the installer's own last line counts
until su -s /bin/sh www-data -c "php /cw/install.php '$CW_SITE'" 2>&1 | grep -qx 'cw: installed'; do sleep 2; done
exec apache2-foreground
