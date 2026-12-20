#!/bin/bash
# cms_exposure lab: a real, installed Joomla (its own command-line installer). Lab network only, throwaway login.
set -eu
cd /var/www/html
[ -e index.php ] || cp -a /usr/src/joomla/. .
until php installation/joomla.php install --no-interaction --site-name=Notes --admin-user=Lab --admin-username=lab-admin \
  --admin-password="$(php -r 'echo bin2hex(random_bytes(16));')" --admin-email=lab@example.test --db-type=mysqli \
  --db-host=cw-db --db-user=cw --db-pass=cw-lab-only --db-name=cw --db-prefix=jm_ --db-encryption=0; do sleep 2; done
rm -rf installation
chown -R www-data:www-data .
exec apache2-foreground
