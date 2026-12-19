#!/bin/bash
# cms_exposure lab: a real, installed WordPress. The image only copies the files; the install below is
# WordPress' own wp_install(), run until the database answers. Lab network only, throwaway login.
#   CW_SITE=<host>   CW_CLOSED=1 (hide the version and the user list)
set -eu
docker-entrypoint.sh apache2 -v >/dev/null 2>&1 || true # copies WordPress and writes wp-config.php
cd /var/www/html
mkdir -p wp-content/mu-plugins
[ -z "${CW_CLOSED:-}" ] || cp /cw/closed.php wp-content/mu-plugins/
[ -z "${CW_NOTICE:-}" ] || cp /cw/notice.php wp-content/mu-plugins/
chown -R www-data:www-data wp-content
until su -s /bin/sh www-data -c "php /cw/install.php '$CW_SITE'"; do sleep 2; done
exec apache2-foreground
