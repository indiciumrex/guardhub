#!/usr/bin/env bash
# tls-truth: testssl.sh 3.2 (pinned) as an independent oracle for tls_cert, tls_config and tls_depth on
# the lab's TLS targets.
#
#   bash test_corpus/oracles/tls/run.sh OUT_DIR
#
# Starts the lab PKI and the TLS targets, runs testssl.sh on each (protocols, standard cipher
# categories, forward secrecy incl. the DH group, server defaults incl. the certificate, CRIME
# (TLS compression), RC4) trusting only the lab CA
# (--add-ca), maps its findings to GuardHub finding keys (tlsmap.py) and fails when a manifest's
# expectations for those keys differ (compare.py). Keys testssl cannot judge are not compared.
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mkdir -p "$1" && cd "$1" && pwd)"
cd "$HERE/../.."
LAB=(docker compose -f docker-compose.lab.yml)
NET=guardhub-lab_lab
TESTSSL=ghcr.io/testssl/testssl.sh:3.2@sha256:4f300dd51db6bd523f7c79aff7f5dc9b03faefe56e0822f493c2cecc8680fe25
TARGETS="clean tls-expired tls-selfsigned tls-wronghost tls-nochain tls-legacy tls-noredirect tls-weak tls-3des tls-rc4 tls-nopfs tls-rsa1024 tls-ssl3 tls-comp tls-dh1024 tls-dh2048 td-nosct td-sha1 td-longlife td-ocsp td-ocspmiss td-preload"
cleanup() { "${LAB[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
services="clean td"
for t in $TARGETS; do [[ $t == tls-* ]] && services+=" $t"; done
# shellcheck disable=SC2086
"${LAB[@]}" up -d --build --quiet-pull $services
docker pull -q "$TESTSSL" >/dev/null
chmod 0777 "$OUT"   # testssl runs as uid 1000
ca="$OUT/lab-ca.pem"
docker run --rm -v guardhub-lab_pki:/pki:ro --entrypoint cat guardhub-lab-tools:local /pki/ca.pem > "$ca"
for t in $TARGETS; do
  svc=$t; [[ $t == td-* ]] && svc=td
  ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "'"$NET"'").IPAddress}}' "guardhub-lab-$svc-1")
  echo "== testssl $t ($ip)"
  docker run --rm --network "$NET" -v "$OUT:/out" "$TESTSSL" --quiet --color 0 --warnings off --overwrite \
    --add-ca /out/lab-ca.pem --ip "$ip" -p -s -f -S -C --rc4 --jsonfile "/out/$t.json" "https://$t.lab.test:443" \
    >"$OUT/$t.log" 2>&1 || true
done
python3 "$HERE/compare.py" "$OUT" manifests $TARGETS
