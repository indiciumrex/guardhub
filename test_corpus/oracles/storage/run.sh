#!/usr/bin/env bash
# storage-truth: an independent oracle for cloud_storage (test_corpus/cloudstorage).
#
#   bash test_corpus/oracles/storage/run.sh OUT_DIR
#
# Starts only the storage stand-ins (SeaweedFS S3 and Azurite, with their init containers), then asks
# each bucket of buckets.tsv (lab design data: which bucket a name under each cst-* site CNAMEs to,
# dns/Corefile.res, or which bucket a page only links raw; not the scanner's parsing) whether an
# ANONYMOUS client may list it, and whether the listing has entries:
#   - S3 and the GCS stand-in (GCS's XML API is S3-compatible): the official AWS CLI, unsigned (--no-sign-request), list-objects-v2 --max-keys 1. Its own
#     client and its own parsing decide; exit 0 = listable, no Contents = empty.
#   - Azure: Azure CLI has no anonymous mode, so one anonymous List Blobs REST call against Azurite,
#     whose container public-access enforcement is the truth (HTTP 200 + EnumerationResults = listable,
#     no <Blob> = empty).
# compare.py then fails when a cst-* manifest's cloud_storage expectations differ from it: a listable
# bucket in scope (cname) must be reported (high with entries, medium empty); a raw-linked one never.
set -Eeuo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mkdir -p "$1" && cd "$1" && pwd)"
cd "$HERE/../.."
LAB=(docker compose -f docker-compose.lab.yml)
NET=guardhub-lab_lab
cleanup() { "${LAB[@]}" down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
"${LAB[@]}" up -d --quiet-pull s3lab azurite
"${LAB[@]}" up --quiet-pull --exit-code-from s3lab-init s3lab-init
"${LAB[@]}" up --quiet-pull --exit-code-from azurite-init azurite-init
AWS=amazon/aws-cli:2.43.3@sha256:60216609894490414bd7b7e59738bd5fccbc885d131dd2d862c704766307c25d
: >"$OUT/oracle.tsv"
while IFS=$'\t' read -r target provider label bucket scope; do
  [[ -z $target || $target == \#* ]] && continue
  if [[ $provider == s3 || $provider == gcs ]]; then # GCS: its stand-in is the S3-compatible bucket
    if n=$(docker run --rm --network "$NET" -e AWS_DEFAULT_REGION=us-east-1 "$AWS" --no-sign-request \
        --endpoint-url http://s3lab.lab.test:8333 s3api list-objects-v2 --bucket "$bucket" --max-keys 1 \
        --query 'length(Contents || `[]`)' --output text 2>/dev/null)
    then if [[ $n == 0 ]]; then v=empty; else v=listable; fi; else v=denied; fi
  else
    AZ=mcr.microsoft.com/azure-cli:2.94.0@sha256:0bcd21fe0c494530e7fb9fdef3f9f848b1802d7f58b9111345256b2c5f7ff9e0
    if docker run --rm --network "$NET" --entrypoint python3 "$AZ" -c '
import sys, urllib.error, urllib.request
u = "http://azurite.lab.test:10000/devstoreaccount1/" + sys.argv[1] + "?restype=container&comp=list&maxresults=1"
try:
    r = urllib.request.urlopen(u, timeout=10)
    b = r.read()
    sys.exit((0 if b"<Blob>" in b else 2) if r.status == 200 and b"<EnumerationResults" in b else 1)
except urllib.error.HTTPError:
    sys.exit(1)' "$bucket"
    then v=listable; else case $? in 2) v=empty ;; *) v=denied ;; esac; fi
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$target" "$provider" "$label" "$v" "$scope" | tee -a "$OUT/oracle.tsv"
done <"$HERE/buckets.tsv"
python3 "$HERE/compare.py" "$OUT/oracle.tsv" manifests
