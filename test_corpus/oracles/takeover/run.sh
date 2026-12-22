#!/usr/bin/env bash
# Ground truth for subdomain_takeover on every lab target (oracle_takeover.py: BIND dig, curl),
# compared with the manifests. Used by CI's takeover-truth job.
#
#   bash test_corpus/oracles/takeover/run.sh OUT_DIR
#
# Only the resolver, the CT stand-in, the provider stand-ins and the st.lab.test web front are
# started: every other target's names are Docker-served lab hosts with no CNAME, so their
# answer does not depend on them running.
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mkdir -p "$1" && cd "$1" && pwd)"
cd "$HERE/../.."
LAB=(docker compose -f docker-compose.lab.yml)
cleanup() { "${LAB[@]}" --profile run down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
"${LAB[@]}" build pki
"${LAB[@]}" up -d pki ddkeys dns-res ct providers dns-web
docker build -q -t gh-oracle-takeover "$HERE" >/dev/null
for i in $(seq 1 60); do # wait until the resolver serves the takeover zone and the stand-ins answer
  docker run --rm --network guardhub-lab_lab --entrypoint sh gh-oracle-takeover -c \
    'dig +short @dns-res.lab.test www.surgepos.st.lab.test CNAME | grep -q . && curl -sf -o /dev/null "http://ct.lab.test/?q=x" && curl -s -o /dev/null http://www.surgepos.st.lab.test/' && break
  [[ $i == 60 ]] && { echo "takeover stand-ins never answered" >&2; exit 1; }
  sleep 2
done
docker run --rm --network guardhub-lab_lab -v "$PWD/manifests:/m:ro" -v "$OUT:/out" gh-oracle-takeover /m /out
