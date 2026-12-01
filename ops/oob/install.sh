#!/usr/bin/env bash
# Install or update the GuardHub OOB collaborator on its host (docs/admin/oob.md). Run as root on
# the collaborator host from an unpacked copy of the repository:
#
#   bash ops/oob/install.sh <git-sha>
#
# Additive only: one container (guardhub-oob, on the reverse proxy's network, no published port),
# one nginx site file, one Let's Encrypt certificate for oob.sunizeka.net, one secret file. No
# firewall rule, no other site and no other container is touched. nginx is reloaded only after
# `nginx -t` passes. The secret is generated here when missing and is never printed.
set -Eeuo pipefail
SHA=${1:?usage: install.sh <git-sha>}
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
DOMAIN=oob.sunizeka.net
QUERY=$DOMAIN                             # path-based: probes and the query API share one name
NGINX=nginx                               # the host's shared reverse proxy container
NET=proxy                                 # its network (the collaborator joins it, nothing else)
SITE=/var/www/nginx/sites-enabled/guardhub-oob.conf
WEBROOT=/var/www/sunizeka                 # already mounted in nginx; ACME challenges only
SECRET_DIR=/etc/guardhub-oob
log() { printf '== %s\n' "$*"; }

# 1. the secret (the scanner gets the same file through a separate, piped step)
install -d -m 0700 "$SECRET_DIR"
if [ ! -s "$SECRET_DIR/secret" ]; then
  (umask 077; openssl rand -hex 32 >"$SECRET_DIR/secret")
  log "secret generated (not printed)"
fi
chown 65532:65532 "$SECRET_DIR/secret"
chmod 0400 "$SECRET_DIR/secret"

# 2. the image and the container
docker build -q -t "guardhub-oob:$SHA" -f "$HERE/Dockerfile" "$REPO/apps/scanner" >/dev/null
subnet=$(docker network inspect "$NET" --format '{{range .IPAM.Config}}{{.Subnet}},{{end}}' | sed 's/,$//')
docker rm -f guardhub-oob >/dev/null 2>&1 || true
docker run -d --name guardhub-oob --restart unless-stopped \
  --network "$NET" --network-alias guardhub-oob \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --memory 64m --cpus 0.25 --pids-limit 64 \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=5 \
  --label org.guardhub.component=oob --label "org.guardhub.version=$SHA" \
  -v "$SECRET_DIR/secret:/run/oobd/secret:ro" \
  "guardhub-oob:$SHA" --domain "$DOMAIN" --secret-file /run/oobd/secret --trusted-proxy "$subnet" >/dev/null
log "guardhub-oob:$SHA running on $NET (trusted proxy $subnet)"

# 3. nginx: the plain-HTTP part first (the certificate needs it), then TLS once the certificate exists
reload() { docker exec "$NGINX" nginx -t -q && docker exec "$NGINX" nginx -s reload; }
backup=""
if [ -f "$SITE" ]; then backup="$SITE.prev"; cp -p "$SITE" "$backup"; fi
restore() { if [ -n "$backup" ]; then cp -p "$backup" "$SITE"; else rm -f "$SITE"; fi; reload || true; }
if [ ! -s "/etc/letsencrypt/live/$QUERY/fullchain.pem" ]; then
  sed '/GUARDHUB_OOB_TLS_BEGIN/,/GUARDHUB_OOB_TLS_END/d' "$HERE/nginx-guardhub-oob.conf" >"$SITE"
  reload || { restore; echo "nginx -t failed: site file restored" >&2; exit 1; }
  certbot certonly --webroot -w "$WEBROOT" -d "$QUERY" --non-interactive --agree-tos \
    --register-unsafely-without-email --keep-until-expiring -q
fi
cp "$HERE/nginx-guardhub-oob.conf" "$SITE"
reload || { restore; echo "nginx -t failed: site file restored" >&2; exit 1; }
rm -f "$SITE.prev"
log "nginx: http://$DOMAIN/<id> -> probes, https://$QUERY/v1/ -> query API"
