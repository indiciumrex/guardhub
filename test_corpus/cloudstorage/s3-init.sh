#!/bin/sh
# Lab buckets for cloud_storage (throwaway lab credentials, not secrets). Anonymous access is
# granted in s3.json per bucket: public-list and public-two may be listed, objects-only may only
# have its objects read (normal static hosting), private grants nothing; gh-lab-missing is never
# created. The gcs.cst-* buckets stand in for Google Cloud Storage (its XML API speaks the same
# ListBucketResult; a GCS bucket served by CNAME is named exactly like the host):
# gcs.cst-public listable, gcs.cst-objects read-only, gcs.cst-private nothing, gcs.cst-missing absent. Every bucket but gh-lab-public-two (listable and empty) gets one object.
set -eu
S3="aws --endpoint-url http://s3lab.lab.test:8333"
i=0; until $S3 s3 ls >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 90 ] || exit 1; sleep 2; done
for b in gh-lab-public-two gh-lab-public-list gh-lab-objects-only gh-lab-private gcs.cst-public.lab.test gcs.cst-objects.lab.test gcs.cst-private.lab.test; do
  $S3 s3api create-bucket --bucket "$b" >/dev/null 2>&1 || true
  [ "$b" = gh-lab-public-two ] && continue # listable but empty
  n=0; until echo "lab object" | $S3 s3 cp - "s3://$b/lab/readme.txt" >/dev/null; do n=$((n+1)); [ $n -lt 10 ] || exit 1; sleep 3; done
done
echo "s3 lab buckets ready"
