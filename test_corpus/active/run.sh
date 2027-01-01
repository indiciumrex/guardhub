#!/usr/bin/env bash
# Gate M (ADR-0008 §9): measure the active checks on the lab and compare the ground truth with
# OWASP ZAP. Lab only: every origin is *.lab.test on the isolated lab network.
#
#   bash test_corpus/active/run.sh OUT_DIR
#
# 1. the light lab targets + DVWA, Juice Shop, WebGoat, the purpose-built av-* sites (avlab) and
#    the OOB collaborator start (no other heavy app)
# 2. login-*.sh make the lab sessions (two accounts each for DVWA, WebGoat, av-idor; lab setup,
#    not the scanner)
# 3. `scanner activelab` (the production active path) scores the active manifests:
#    docs/accuracy-active/ (scorecards) + OUT_DIR/activelab-results.json (findings + request logs)
# 4. the pinned ZAP oracle (+ the pinned ascanrulesBeta add-on: CORS 40040, SSRF 40046) scans
#    every manifest origin with the same session and route list. compare.py gates on the lab
#    ground truth (the manifests): it fails on any scanner FP/FN/error, on a ground-truth
#    vulnerability ZAP confirms and the scanner missed, and on an unmeasured target; ZAP's own
#    disagreements with the ground truth are logged as oracle noise. active_idor's ZAP oracle is the
#    pinned Access Control add-on (4b): account B replays A's object URLs, every one DENIED for B
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mkdir -p "$1" && cd "$1" && pwd)"
cd "$HERE/.."
LAB=(docker compose -f docker-compose.lab.yml)
NET=guardhub-lab_lab
ZAP_IMAGE=zaproxy/zap-stable:2.17.0@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af
# ZAP's beta scan rules (CORS 40040, SSRF 40046 are not in zap-stable), pinned by release + sha256
ZAP_BETA_URL=https://github.com/zaproxy/zap-extensions/releases/download/ascanrulesBeta-v67/ascanrulesBeta-beta-67.zap
ZAP_BETA_SHA=81e84d592b1f7ad803470bcc8d8b659d4f7e21370546a482b606207e57a7db69
# ZAP's Access Control add-on (active_idor, alert 10102) and the commonlib it needs (>= 1.43; ZAP
# 2.17.0 ships 1.39), pinned by release + sha256
ZAP_ACL_URL=https://github.com/zaproxy/zap-extensions/releases/download/accessControl-v13/accessControl-alpha-13.zap
ZAP_ACL_SHA=4c3cad240fc797f8e5a013236fd98e1256a03938fc31eb621e0bedf367760f07
ZAP_COMMONLIB_URL=https://github.com/zaproxy/zap-extensions/releases/download/commonlib-v1.45.0/commonlib-release-1.45.0.zap
ZAP_COMMONLIB_SHA=f09eb7f64708be0781f7b443462d0fad33c272ccb115f0760522e00472750dfc
cleanup() {
  "${LAB[@]}" --profile run down -v --remove-orphans >/dev/null 2>&1 || true
  rm -f active/manifests/*-session.json
}
trap cleanup EXIT
cleanup
export LAB_SOURCE=${LAB_SOURCE:-$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)}

# 1. services: everything except the heavy apps this gate does not use
skip=" wordpress wordpress-db drupal phpmyadmin grafana repolab "
services=()
for s in $("${LAB[@]}" config --services); do
  [[ $skip == *" $s "* || $s == xs-* || $s == wk* || $s == cw* || $s == fs || $s == oi* || $s == ss-* || $s == dr-* || $s == rdap || $s == tp ]] || services+=("$s")
done
"${LAB[@]}" up -d --build --quiet-pull "${services[@]}"

origins=$(awk '/^origin:/ {print $2}' active/manifests/*.yaml)
hosts=$( (for o in $origins; do o=${o#*://}; echo "${o%%[:/]*}"; done; echo oob.lab.test) | sort -u | paste -sd, -)
tools() { docker run --rm --network "$NET" -v "$PWD/active:/a" -v "$OUT:/out" -v "$PWD/../docs:/docs" "$@"; }

# every origin must answer before anything is measured
for o in $origins; do
  tools guardhub-lab-tools:local sh -c "i=0; until curl -sk -o /dev/null --max-time 3 $o/; do i=\$((i+1)); [ \$i -lt 120 ] || exit 1; sleep 2; done" \
    || { echo "lab target $o never answered" >&2; exit 1; }
  echo "up: $o"
done

# 2. the lab sessions (two consented lab accounts per logged-in target)
tools guardhub-lab-tools:local sh /a/login-dvwa.sh /a/manifests/dvwa-session.json
tools guardhub-lab-tools:local sh /a/login-avidor.sh /a/manifests/av-idor-session.json
tools guardhub-lab-tools:local sh /a/login-webgoat.sh /a/manifests/webgoat-session.json
for s in av-auth av-auth2 av-auth-safe; do
  tools guardhub-lab-tools:local sh /a/login-avauth.sh /a/manifests/"$s"-session.json http://"$s".lab.test
done

# 3. the measurement (production path; 5 requests/s against the local lab instead of 1)
mkdir -p ../docs/accuracy-active
measured=$("${LAB[@]}" logs --no-log-prefix avlab 2>/dev/null | wc -l)
tools -e SCANNER_ALLOW_PRIVATE_HOSTS="$hosts" guardhub-lab-tools:local \
  scanner activelab --manifests /a/manifests --out /docs/accuracy-active \
  --results /out/activelab-results.json --source "$LAB_SOURCE" --rps 5 --oob http://oob.lab.test
# do-no-harm on the JSON reach (active_idor): av-idor3's API names a cancel link and a route
# template next to its objects; the scanner's access record must show neither was requested.
# Only the path is matched: active_graphql's introspection probe carries `{__schema�}` in its
# query string on every site, and that is not a route template.
sleep 1
if "${LAB[@]}" logs --no-log-prefix avlab 2>/dev/null | tail -n +$((measured + 1)) |
  grep -E '^avlab av-idor3\.lab\.test(:[0-9]+)? [^ ?]*(/cancel|%7[Bb]|\{|\$)'; then
  echo "av-idor3: a state-changing link or a route template was requested" >&2; exit 1
fi

# 3b. the founder-checkpoint proof, rehearsed in the lab (ADR-0008 §8.1): `scanner activeproof`
#     at the production rate (1 request/s) with two excluded paths; the proof sets the scan's
#     kill key after 8 sent requests. It must hold on both sides: the scanner's report (scope
#     probes refused, stop ≤ 2 s after the kill, ≥ 0.9 s between requests) and the target's own
#     access record (avlab logs host, path, User-Agent): nothing excluded or out of scope arrived,
#     and exactly as many GuardHub-Active requests as the report says were sent.
before=$("${LAB[@]}" logs --no-log-prefix avlab 2>/dev/null | wc -l)
tools -e SCANNER_ALLOW_PRIVATE_HOSTS=av-xss.lab.test -e REDIS_URL=redis://redis.lab.test:6379/0 \
  guardhub-lab-tools:local scanner activeproof --origin http://av-xss.lab.test --check active_xss \
  --exclude /profile,/lang --kill-after 8 --out /out/activeproof-lab.json
sleep 1
"${LAB[@]}" logs --no-log-prefix avlab 2>/dev/null | tail -n +$((before + 1)) | grep '^avlab ' >"$OUT/activeproof-lab-access.log" || true
python3 active/check_activeproof.py "$OUT/activeproof-lab.json" "$OUT/activeproof-lab-access.log" /profile /lang

# 3c. GraphQL injection ground truth (active_graphql; ZAP has no GraphQL-argument injection oracle): an
#     independent client learns each schema (full introspection by POST, or GET) and tries a true/false
#     boolean pair in every String/ID argument; the injectable arguments must be exactly the manifests' expectations.
tools -v "$PWD/oracles/graphql:/g:ro" python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322 python3 -I /g/oracle_gql.py $origins >"$OUT/gql-truth.tsv"
python3 oracles/graphql/compare_gql.py "$OUT/gql-truth.tsv" active/manifests

# 3d. IDOR / BOLA ground truth (ZAP's active scan has no IDOR rule; its Access Control add-on runs in 4b): an independent client GETs every object URL of
#     account A from the lab's design data (oracles/idor/objects.tsv) as A, as B and anonymously and
#     classifies it with plain marker rules; its cross-account reads must be the manifests' exactly.
tools -v "$PWD/oracles/idor:/i:ro" python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322   python3 -I /i/oracle_idor.py /a/manifests/av-idor-session.json /i/objects.tsv >"$OUT/idor-truth.tsv"
python3 oracles/idor/compare_idor.py "$OUT/idor-truth.tsv" active/manifests

# 3e. auth & session ground truth (active_auth; ZAP has no rule): a second, from-scratch client
#     tests session fixation and username / reset enumeration on every auth site, reading the
#     lab account's credentials from the manifest's session file. Its findings must be the
#     manifests' active_auth expectations exactly. (run.sh builds the arguments with PyYAML on the
#     host; the oracle itself is stdlib-only, so it runs in the pinned python image.)
authargs=$(python3 - active/manifests <<'PY'
import glob, json, os, sys
import yaml
d = sys.argv[1]
for p in sorted(glob.glob(os.path.join(d, "*.yaml"))):
    m = yaml.safe_load(open(p, encoding="utf-8"))
    if "active_auth" not in (m.get("checks") or []) or not m.get("sessions"):
        continue
    sfile = os.path.join(d, m["sessions"])
    if not os.path.exists(sfile):
        continue
    creds = json.load(open(sfile, encoding="utf-8")).get("creds") or {}
    if not creds.get("username"):
        continue
    print(f'{m["target"]}::{m["origin"].rstrip("/")}::/a/manifests/{m["sessions"]}')
PY
)
if [ -n "$authargs" ]; then
  # shellcheck disable=SC2086
  tools -v "$PWD/oracles/auth:/au:ro" python:3.12-alpine3.22@sha256:a190708a2dec1bd18b1decb539f8e8f5407abaa9bf39cacda583f7f8c11db322 python3 -I /au/oracle_auth.py $authargs >"$OUT/auth-truth.tsv"
else
  : >"$OUT/auth-truth.tsv"
fi
python3 oracles/auth/compare_auth.py "$OUT/auth-truth.tsv" active/manifests

# 4. ground truth: ZAP on every origin, logged in as account A where the manifest has sessions,
#    starting from the manifest's route list too
beta="$OUT/zap-addon/ascanrulesBeta-beta-67.zap"
mkdir -p "$OUT/zap-addon"
curl -sSfL -o "$beta" "$ZAP_BETA_URL"
echo "$ZAP_BETA_SHA  $beta" | sha256sum -c - || { echo "ZAP add-on checksum mismatch" >&2; exit 1; }
docker pull -q "$ZAP_IMAGE" >/dev/null
python3 - active/manifests > "$OUT/zap-targets.tsv" <<'PY'
import glob, json, os, sys
import yaml
d = sys.argv[1]
for p in sorted(glob.glob(os.path.join(d, "*.yaml"))):
    m = yaml.safe_load(open(p, encoding="utf-8"))
    cookie = ""
    if m.get("sessions"):
        cookie = json.load(open(os.path.join(d, m["sessions"]), encoding="utf-8"))["a"]["cookie"]
    o = m["origin"].rstrip("/")
    print("|".join([o, cookie, json.dumps([o + s for s in m.get("start") or []])]))  # "|": an empty cookie must stay a field
PY
while IFS='|' read -r o c seeds; do
  name=$(echo "$o" | sed 's#^[a-z]*://##; s#[^a-zA-Z0-9]#-#g')
  echo "== zap $o"
  docker run --rm --network "$NET" --network-alias zap.lab.test -v "$PWD/oracles/zap:/o:ro"     -v "$beta:/zap/plugin/ascanrulesBeta-beta-67.zap:ro" "$ZAP_IMAGE" sh -c '
    zap.sh -daemon -host 127.0.0.1 -port 8090 -config api.disablekey=true >/tmp/zap.log 2>&1 &
    python3 -c "
import time, urllib.request
for _ in range(120):
    try:
        urllib.request.urlopen(\"http://127.0.0.1:8090\", timeout=2); break
    except Exception:
        time.sleep(2)
else:
    raise SystemExit(\"zap daemon never started\")"
    python3 /o/oracle_zap.py "$0" "$1" "$2"' "$o" "$c" "$seeds" > "$OUT/zap-$name.json" < /dev/null
done < "$OUT/zap-targets.tsv"
# 4b. active_idor's ZAP oracle: a fresh ZAP per IDOR site with the pinned Access Control add-on
#     (oracle_zap_acl.py): A's object URLs (objects.tsv) requested once as A, B's session learned
#     from one home-page GET as B, then the add-on replays each object GET as B (all DENIED for B)
acl="$OUT/zap-addon/accessControl-alpha-13.zap"; clib="$OUT/zap-addon/commonlib-release-1.45.0.zap"
curl -sSfL -o "$acl" "$ZAP_ACL_URL"; curl -sSfL -o "$clib" "$ZAP_COMMONLIB_URL"
printf '%s  %s\n%s  %s\n' "$ZAP_ACL_SHA" "$acl" "$ZAP_COMMONLIB_SHA" "$clib" | sha256sum -c - \
  || { echo "ZAP access-control add-on checksum mismatch" >&2; exit 1; }
for t in $(grep -v '^#' oracles/idor/objects.tsv | cut -f1 | sort -u); do
  o=$(python3 -c 'import glob,sys,yaml
for p in glob.glob(sys.argv[1] + "/*.yaml"):
    m = yaml.safe_load(open(p, encoding="utf-8"))
    if m["target"] == sys.argv[2]: print(m["origin"].rstrip("/"))' active/manifests "$t")
  [ -n "$o" ] || { echo "objects.tsv target $t has no manifest" >&2; exit 1; }
  echo "== zap access control $o"
  docker run --rm --network "$NET" -v "$PWD/oracles/zap:/o:ro" -v "$PWD/oracles/idor:/i:ro" \
    -v "$PWD/active/manifests:/m:ro" -v "$acl:/zap/plugin/accessControl-alpha-13.zap:ro" \
    -v "$clib:/zap/plugin/commonlib-release-1.45.0.zap:ro" "$ZAP_IMAGE" sh -c '
    zap.sh -daemon -host 127.0.0.1 -port 8090 -config api.disablekey=true >/tmp/zap.log 2>&1 &
    python3 -c "
import time, urllib.request
for _ in range(120):
    try:
        urllib.request.urlopen(\"http://127.0.0.1:8090\", timeout=2); break
    except Exception:
        time.sleep(2)
else:
    raise SystemExit(\"zap daemon never started\")"
    python3 /o/oracle_zap_acl.py "$0" /m/av-idor-session.json /i/objects.tsv' "$o" \
    > "$OUT/zap-acl-$t.json" < /dev/null
done
python3 oracles/zap/compare.py "$OUT" ../docs/accuracy-active/scorecard.json
