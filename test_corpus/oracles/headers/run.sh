#!/usr/bin/env bash
# Ground truth for header_quality, cookie_depth, exposed_files (oracles/files) js_libraries (oracles/js), content_signals (oracles/content + Observatory), js_secrets (oracles/secrets), graphql_exposure (oracles/graphql), security_txt (oracles/securitytxt) exposed_services (oracles/services), weak_signing_keys (oracles/signing), cms_exposure (oracles/cms), form_security (oracles/forms), baas_config (oracles/baas), oidc_config (oracles/oidc), ssh_config (oracles/ssh), domain_registration and third_party_scripts (oracles/registry), open_admin (oracles/admin), info_leak (oracles/infoleak + OWASP ZAP's passive rules) on every lab site target, from Mozilla's HTTP
# Observatory and Google's CSP Evaluator (oracle_headers.mjs), then a comparison
# with the manifests (compare.py). Used by CI's header-truth job.
#
#   bash test_corpus/oracles/headers/run.sh OUT_DIR
#
# The light targets (nginx, DNS stand-ins) run together. The heavy third-party
# apps run one at a time: start, wait until ready, measure, remove; the next
# one starts only after the previous one is gone.
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mkdir -p "$1" && cd "$1" && pwd)"
cd "$HERE/../.."
LAB=(docker compose -f docker-compose.lab.yml)
NET=guardhub-lab_lab
cleanup() {
  docker rm -f gh-zap-pscan >/dev/null 2>&1 || true
  "${LAB[@]}" --profile run down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

# Heavy-app image pulls: a dropped registry download ("short read ... unexpected EOF") is
# retried up to 3 times, 20 s apart. The heavy apps use registry images pinned by digest
# (xs-search: the nginx:1.27-alpine tag the light set also uses), so a retry fetches the
# same image and never changes what is measured; a persistent failure still fails. The
# light set is left as it was: some of its services share a locally built image.
pull() {
  local n
  for n in 1 2 3; do
    "${LAB[@]}" pull --quiet "$@" && return 0
    echo "image pull failed (attempt $n/3): $*" >&2
    ((n < 3)) && sleep 20
  done
  return 1
}

# app manifest -> its services (start order), from test_corpus/heavy-apps.txt
declare -A HEAVY=()
HEAVY_ORDER=()
while read -r app svcs; do
  [[ -z $app || $app == \#* ]] && continue
  HEAVY[$app]=$svcs
  HEAVY_ORDER+=("$app")
done < heavy-apps.txt
heavy_services=" $(printf '%s ' "${HEAVY[@]}") "

origin_of() { awk '/^origin:/ {print $2; exit}' "manifests/$1.yaml"; }
light=()
for f in $(grep -l 'header_quality' manifests/*.yaml); do
  t=$(basename "$f" .yaml)
  [[ -n "${HEAVY[$t]:-}" ]] && continue
  o=$(origin_of "$t"); [[ -n "$o" ]] && light+=("$o")
done

docker build -q -t gh-oracle-headers "$HERE" >/dev/null
docker build -q -t gh-oracle-files "$HERE/../files" >/dev/null
docker build -q -t gh-oracle-js "$HERE/../js" >/dev/null
docker build -q -t gh-oracle-content "$HERE/../content" >/dev/null
docker build -q -t gh-oracle-secrets "$HERE/../secrets" >/dev/null
docker build -q -t gh-oracle-graphql "$HERE/../graphql" >/dev/null
docker build -q -t gh-oracle-securitytxt "$HERE/../securitytxt" >/dev/null
docker build -q -t gh-oracle-services "$HERE/../services" >/dev/null
docker build -q -t gh-oracle-signing "$HERE/../signing" >/dev/null
docker build -q -t gh-oracle-cms "$HERE/../cms" >/dev/null
docker build -q -t gh-oracle-forms "$HERE/../forms" >/dev/null
docker build -q -t gh-oracle-baas "$HERE/../baas" >/dev/null
docker build -q -t gh-oracle-oidc "$HERE/../oidc" >/dev/null
docker build -q -t gh-oracle-ssh "$HERE/../ssh" >/dev/null
docker build -q -t gh-oracle-registry "$HERE/../registry" >/dev/null
docker build -q -t gh-oracle-admin "$HERE/../admin" >/dev/null
docker build -q -t gh-oracle-infoleak "$HERE/../infoleak" >/dev/null
files_oracle() { # files_oracle OUTFILE origins...   (exposed_files truth, curl + libmagic)
  local out=$1; shift
  docker run --rm --network "$NET" gh-oracle-files "$@" > "$out"
}
js_oracle() { # js_oracle OUTFILE origins...   (js_libraries truth, retire.js)
  local out=$1; shift
  # content, not TLS, is judged here: certificate checks relaxed, as the files oracle (curl -k)
  docker run --rm --network "$NET" "${RELAX[@]}" gh-oracle-js "$@" > "$out"
}
content_oracle() { # content_oracle OUTFILE origins...   (content_signals mixed content, Chromium)
  local out=$1; shift
  docker run --rm --network "$NET" --ipc=host gh-oracle-content "$@" > "$out"
}
secrets_oracle() { # secrets_oracle OUTFILE origins...   (js_secrets truth, gitleaks)
  local out=$1; shift
  docker run --rm --network "$NET" gh-oracle-secrets "$@" > "$out"
}
graphql_oracle() { # graphql_oracle OUTFILE origins...   (graphql_exposure truth, own client)
  local out=$1; shift
  docker run --rm --network "$NET" gh-oracle-graphql "$@" > "$out"
}
securitytxt_oracle() { # securitytxt_oracle OUTFILE origins...   (security_txt truth, sectxt)
  local out=$1; shift
  docker run --rm --network "$NET" gh-oracle-securitytxt "$@" > "$out"
}
# Cassandra's own shell (cqlsh) from the lab's pinned image (docker-compose.lab.yml, xs-cass-db): cassandra_open
# when it reads system.local without credentials. Only hosts whose 9042 accepts a connection are asked.
CQL_IMAGE=cassandra:5.0.2@sha256:9945dafdc759800f1e129ee871e45c9d3aa304fb5149148bde8685ae9812b81b
cql_oracle() { # cql_oracle OUTFILE origins...   (merges cassandra_open into the services oracle's output)
  local out=$1 o h open
  shift
  # one container tries every host's 9042; only those that accept are asked with cqlsh
  # (a batch with no 9042 open at all is the usual case and must not fail the run)
  open=" $(docker run --rm --network "$NET" --entrypoint bash "$CQL_IMAGE" -c \
    'for o in "$@"; do h=${o#*://}; h=${h%%[:/]*}; if timeout 3 bash -c "</dev/tcp/$h/9042" 2>/dev/null; then echo "$o"; fi; done' \
    _ "$@" | tr '\n' ' ') " || true
  for o in "$@"; do
    [[ $open == *" $o "* ]] || continue
    h=${o#*://}; h=${h%%[:/]*}
    if docker run --rm --network "$NET" --entrypoint cqlsh "$CQL_IMAGE" --connect-timeout=10 --request-timeout=10 \
      -e "SELECT release_version FROM system.local" "$h" 9042 >/dev/null 2>&1; then
      python3 - "$out" "$o" "$h" "anonymous cqlsh read of system.local OK" <<'PY'
import json, sys
out, o, h, note = sys.argv[1:]
d = json.load(open(out))
d[o]["service_keys"] = sorted(d[o]["service_keys"] + [f"cassandra_open:{h}:9042"])
d[o]["notes"].append(":9042 " + note)
json.dump(d, open(out, "w"), indent=1)
PY
    else
      python3 - "$out" "$o" <<'PY'
import json, sys
out, o = sys.argv[1:]
d = json.load(open(out))
d[o]["notes"].append(":9042 no anonymous cqlsh read")
json.dump(d, open(out, "w"), indent=1)
PY
    fi
  done
}
services_oracle() { # services_oracle OUTFILE origins...   (exposed_services truth, the official clients)
  local out=$1; shift
  docker run --rm --network "$NET" -v "$PWD/service-ports.txt:/o/service-ports.txt:ro" gh-oracle-services "$@" > "$out"
  cql_oracle "$out" "$@"
}
signing_oracle() { # signing_oracle OUTFILE origins...   (weak_signing_keys truth, badsecrets)
  local out=$1; shift
  docker run --rm --network "$NET" gh-oracle-signing "$@" > "$out"
}
cms_oracle() { # cms_oracle OUTFILE origins...   (cms_exposure truth, the products' own interfaces)
  local out=$1; shift
  docker run --rm --network "$NET" -v "$HERE/../../osv:/osv:ro" gh-oracle-cms "$@" > "$out"
}
forms_oracle() { # forms_oracle OUTFILE origins...   (form_security truth, Chromium submits, nothing arrives)
  local out=$1; shift
  docker run --rm --network "$NET" --ipc=host gh-oracle-forms "$@" > "$out"
}
baas_oracle() { # baas_oracle OUTFILE origins...   (baas_config truth, the provider's key formats + PyJWT)
  local out=$1; shift
  docker run --rm --network "$NET" gh-oracle-baas "$@" > "$out"
}
oidc_oracle() { # oidc_oracle OUTFILE origins...   (oidc_config truth, jwcrypto + OpenSSL)
  local out=$1; shift
  docker run --rm --network "$NET" gh-oracle-oidc "$@" > "$out"
}
ssh_oracle() { # ssh_oracle OUTFILE origins...   (ssh_config truth, ssh-audit)
  local out=$1; shift
  docker run --rm --network "$NET" -v "$PWD/service-ports.txt:/o/service-ports.txt:ro" gh-oracle-ssh "$@" > "$out"
}
registry_oracle() { # registry_oracle OUTFILE origins...   (domain_registration truth, whoisit; third_party_scripts truth, html5lib + dig + whoisit)
  local out=$1; shift
  docker run --rm --network "$NET" gh-oracle-registry "$@" > "$out"
}
admin_oracle() { # admin_oracle OUTFILE origins...   (open_admin truth, the products' own APIs + prometheus_client)
  local out=$1; shift
  docker run --rm --network "$NET" gh-oracle-admin "$@" > "$out"
}
# OWASP ZAP 2.17.0 (the image active-lab pins), passive rules only: one daemon for the whole run,
# on the lab network; the infoleak oracle fetches its URLs through it and reads its alerts.
ZAP_IMAGE=zaproxy/zap-stable:2.17.0@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af
ZAP_URL=http://zap-pscan.lab.test:8090
zap_start() {
  docker pull -q "$ZAP_IMAGE" >/dev/null
  docker run -d --name gh-zap-pscan --network "$NET" --network-alias zap-pscan.lab.test "$ZAP_IMAGE" \
    zap.sh -daemon -host 0.0.0.0 -port 8090 -config api.disablekey=true \
    -config api.addrs.addr.name=.* -config api.addrs.addr.regex=true >/dev/null
  docker run --rm --network "$NET" --entrypoint python3 gh-oracle-infoleak -c '
import sys, time, urllib.request
for _ in range(180):
    try:
        urllib.request.urlopen(sys.argv[1] + "/JSON/core/view/version/", timeout=5).read(); sys.exit(0)
    except Exception:
        time.sleep(2)
sys.exit("ZAP daemon never started")' "$ZAP_URL"
}
infoleak_oracle() { # infoleak_oracle OUTFILE origins...   (info_leak truth, stdlib + ZAP passive rules)
  local out=$1; shift
  docker run --rm --network "$NET" -e ZAP_PROXY="$ZAP_URL" gh-oracle-infoleak "$@" > "$out"
}
RELAX=(-e NODE_TLS_REJECT_UNAUTHORIZED=0 -e "NODE_OPTIONS=--tls-min-v1.0 --tls-cipher-list=DEFAULT@SECLEVEL=0")
oracle() { # oracle OUTFILE [docker -e ...] -- origins...
  local out=$1; shift; local env=()
  while [[ $1 != -- ]]; do env+=("$1"); shift; done; shift
  docker run --rm --network "$NET" -v guardhub-lab_pki:/pki:ro -e NODE_EXTRA_CA_CERTS=/pki/ca.pem \
    "${env[@]}" gh-oracle-headers "$@" > "$out"
}
wait_ready() {
  docker run --rm --network "$NET" "${RELAX[@]}" --entrypoint node gh-oracle-headers /o/wait.mjs "$@"
}

# 1. light targets, all together
light_services=()
for s in $("${LAB[@]}" config --services); do
  [[ $heavy_services == *" $s "* || $s == repolab ]] && continue
  light_services+=("$s")
done
echo "light services: ${light_services[*]}"
"${LAB[@]}" up -d --build --quiet-pull "${light_services[@]}"
wait_ready --soft "${light[@]}"
zap_start
oracle "$OUT/light.json" -- "${light[@]}"
files_oracle "$OUT/files-light.json" "${light[@]}"
js_oracle "$OUT/js-light.json" "${light[@]}"
content_oracle "$OUT/content-light.json" "${light[@]}"
secrets_oracle "$OUT/secrets-light.json" "${light[@]}"
graphql_oracle "$OUT/gql-light.json" "${light[@]}"
securitytxt_oracle "$OUT/sectxt-light.json" "${light[@]}"
services_oracle "$OUT/services-light.json" "${light[@]}"
signing_oracle "$OUT/signing-light.json" "${light[@]}"
cms_oracle "$OUT/cms-light.json" "${light[@]}"
forms_oracle "$OUT/forms-light.json" "${light[@]}"
baas_oracle "$OUT/baas-light.json" "${light[@]}"
oidc_oracle "$OUT/oidc-light.json" "${light[@]}"
ssh_oracle "$OUT/ssh-light.json" "${light[@]}"
registry_oracle "$OUT/registry-light.json" "${light[@]}"
admin_oracle "$OUT/admin-light.json" "${light[@]}"
infoleak_oracle "$OUT/infoleak-light.json" "${light[@]}"
# targets whose TLS Node refuses (expired, self-signed, SHA-1, legacy ciphers...): read
# again with certificate checks relaxed, marked as such in the notes
mapfile -t refused < <(python3 -c 'import json,sys
for o,t in json.load(open(sys.argv[1])).items():
    if any(n.startswith("fetch failed") for n in t["notes"]): print(o)' "$OUT/light.json")
if ((${#refused[@]})); then
  oracle "$OUT/light-relaxed.json" "${RELAX[@]}" -- "${refused[@]}"
fi

# 2. heavy apps, one at a time (skipped on pull requests: LAB_SKIP_HEAVY=1, compare.py
#    then reports their pairs as SKIPPED; pushes to main measure them)
[[ ${LAB_SKIP_HEAVY:-} == 1 ]] && { echo "heavy apps skipped (LAB_SKIP_HEAVY=1)"; HEAVY_ORDER=(); }
for app in "${HEAVY_ORDER[@]}"; do
  read -r -a svcs <<< "${HEAVY[$app]}"
  o=$(origin_of "$app")
  echo "== $app (${svcs[*]}) $o"
  pull "${svcs[@]}"
  "${LAB[@]}" up -d --quiet-pull "${svcs[@]}"
  wait_ready "$o"
  oracle "$OUT/app-$app.json" -- "$o"
  files_oracle "$OUT/files-app-$app.json" "$o"
  js_oracle "$OUT/js-app-$app.json" "$o"
  content_oracle "$OUT/content-app-$app.json" "$o"
  secrets_oracle "$OUT/secrets-app-$app.json" "$o"
  graphql_oracle "$OUT/gql-app-$app.json" "$o"
  securitytxt_oracle "$OUT/sectxt-app-$app.json" "$o"
  services_oracle "$OUT/services-app-$app.json" "$o"
  signing_oracle "$OUT/signing-app-$app.json" "$o"
  cms_oracle "$OUT/cms-app-$app.json" "$o"
  forms_oracle "$OUT/forms-app-$app.json" "$o"
  baas_oracle "$OUT/baas-app-$app.json" "$o"
  oidc_oracle "$OUT/oidc-app-$app.json" "$o"
  ssh_oracle "$OUT/ssh-app-$app.json" "$o"
  registry_oracle "$OUT/registry-app-$app.json" "$o"
  admin_oracle "$OUT/admin-app-$app.json" "$o"
  infoleak_oracle "$OUT/infoleak-app-$app.json" "$o"
  "${LAB[@]}" rm -s -f -v "${svcs[@]}" >/dev/null
  echo "removed: ${svcs[*]}"
done

python3 "$HERE/compare.py" "$OUT"
