#!/usr/bin/env bash
# Gate M, measured with the REAL OOB collaborator (docs/admin/oob.md) instead of the lab's
# laboob. It uses the same production path as run.sh step 3 (`scanner activelab`). SSRF probes
# carry http://<oob-domain>/<id> (path-based) and the scanner asks oobd's HTTPS query API, with the shared
# secret, whether the lab target fetched it.
#
#   OOB_SECRET_FILE=/path/to/secret bash test_corpus/active/run_realoob.sh OUT_DIR
#
# Targets: every av-* site plus DVWA. Together they hold every SSRF positive in the lab, and the
# av-* sites include the SSRF look-alikes (allow-listed and non-fetching). juice-shop, webgoat and
# the clean-* sites have no SSRF positive and are not started. For the run only, avlab and DVWA
# get a non-internal network (realoob.override.yml) so they can reach the collaborator.
# Scorecards: docs/accuracy-active-oob/.
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mkdir -p "$1" && cd "$1" && pwd)"
SECRET=${OOB_SECRET_FILE:?OOB_SECRET_FILE: the collaborator query secret (a file, never a value)}
OOB_API=${OOB_API:-https://oob.sunizeka.net}
OOB_DOMAIN=${OOB_DOMAIN:-oob.sunizeka.net}
cd "$HERE/.."
P=guardhub-lab-oob
LAB=(docker compose -p "$P" -f docker-compose.lab.yml -f active/realoob.override.yml)
MAN="$OUT/manifests"
cleanup() {
  "${LAB[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$MAN"
}
trap cleanup EXIT
cleanup
export LAB_SOURCE=${LAB_SOURCE:-$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)}

"${LAB[@]}" build -q pki
"${LAB[@]}" up -d --quiet-pull avlab dvwa dvwa-db
mkdir -p "$MAN"
cp active/manifests/av-*.yaml active/manifests/dvwa.yaml "$MAN/"
origins=$(awk '/^origin:/ {print $2}' "$MAN"/*.yaml)
hosts=$( (for o in $origins; do o=${o#*://}; echo "${o%%[:/]*}"; done) | sort -u | paste -sd, -)
tools() {
  docker run --rm --network "${P}_lab" --network "${P}_oobnet" -v "$HERE:/a:ro" -v "$MAN:/m" -v "$OUT:/out" \
    -v "$SECRET:/run/oob-secret:ro" "$@"
}
for o in $origins; do
  tools guardhub-lab-tools:local sh -c "i=0; until curl -sk -o /dev/null --max-time 3 $o/; do i=\$((i+1)); [ \$i -lt 120 ] || exit 1; sleep 2; done" \
    || { echo "lab target $o never answered" >&2; exit 1; }
done
tools guardhub-lab-tools:local sh /a/login-dvwa.sh /m/dvwa-session.json
tools guardhub-lab-tools:local sh /a/login-avidor.sh /m/av-idor-session.json
# the targets reach the real collaborator (else every SSRF positive would be a silent miss)
tools guardhub-lab-tools:local sh -c "curl -s -o /dev/null -w '%{http_code}' http://$OOB_DOMAIN/reach-check-$(openssl rand -hex 4) | grep -qx 204" ||
  { echo "the lab cannot reach the collaborator" >&2; exit 1; }
mkdir -p "$OUT/scorecards"
tools -e SCANNER_ALLOW_PRIVATE_HOSTS="$hosts" guardhub-lab-tools:local \
  scanner activelab --manifests /m --out /out/scorecards --results /out/activelab-results.json \
  --source "$LAB_SOURCE" --rps 5 --oob "$OOB_API" --oob-domain "$OOB_DOMAIN" --oob-secret-file /run/oob-secret
echo "scorecards: $OUT/scorecards"
