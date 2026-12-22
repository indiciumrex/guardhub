#!/bin/sh
# Runs inside the lab runner container: wait for every target to answer, then
# measure. The scanner itself refuses anything that is not *.lab.test.
# Writes docs/accuracy/ (scorecards) and packages/shared/accuracy.json (the
# API's gate); raw findings stay inside the container (/tmp).
set -eu
for origin in $(grep -h '^origin:' /corpus/manifests/*.yaml | awk '{print $2}'); do
  i=0
  until curl -sk -o /dev/null --max-time 3 "$origin/"; do
    i=$((i + 1)); [ "$i" -lt 90 ] || { echo "lab target $origin never answered" >&2; exit 1; }
    sleep 2
  done
  echo "up: $origin"
done
# The services behind the exposed_services and ssh_config targets. curl exits 7 while a port refuses the connection.
while read -r target ports; do
  [ -f "/corpus/manifests/$target.yaml" ] || continue # also skips the comments and, in a light lab, the heavy ones
  for port in $ports; do
    i=0
    # 300 x 2 s: a database that creates its login on first start restarts itself, which on a
    # runner starting the whole lab at once can take well over 3 minutes (main run 50896342744).
    while curl -s -o /dev/null --max-time 2 "http://$target.lab.test:$port/"; [ $? -eq 7 ]; do
      i=$((i + 1)); [ "$i" -lt 300 ] || { echo "lab service $target:$port never answered" >&2; exit 1; }
      sleep 2
    done
    echo "up: $target:$port"
  done
done < /corpus/service-ports.txt
# Repository targets: the GitHub/OSV stand-in must answer too.
i=0
until curl -s -o /dev/null --max-time 3 http://github.lab.test/healthz; do
  i=$((i + 1)); [ "$i" -lt 90 ] || { echo "repo stand-in never answered" >&2; exit 1; }
  sleep 2
done
echo "up: github.lab.test (repo targets)"
# domain_registration: the registry stand-in.
i=0
until curl -sf -o /dev/null --max-time 3 http://rdap.lab.test/domain/clean.lab.test; do
  i=$((i + 1)); [ "$i" -lt 90 ] || { echo "registry stand-in never answered" >&2; exit 1; }
  sleep 2
done
echo "up: rdap.lab.test (domain registry)"
exec scanner lab --manifests /corpus/manifests --out /out --results /tmp/raw-results.json \
  --roots /pki/ca.pem --source "$LAB_SOURCE" --shared /shared/accuracy.json   --dns-recursion-probe clean.lab.test.
