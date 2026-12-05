#!/bin/sh
# Lab buckets for cloud_storage (throwaway lab credentials, not secrets). Anonymous access is
# granted in s3.json per bucket: public-list and public-two may be listed, objects-only may only
# have its objects read (normal static hosting), private grants nothing; gh-lab-missing is never
# created. Every bucket gets one object, so a listing has an entry to show.
set -eu
S3="aws --endpoint-url http://s3lab.lab.test:8333"
i=0; until $S3 s3 ls >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 90 ] || exit 1; sleep 2; done
for b in gh-lab-public-list gh-lab-public-two gh-lab-objects-only gh-lab-private; do
  $S3 s3api create-bucket --bucket "$b" >/dev/null 2>&1 || true
  echo "lab object" | $S3 s3 cp - "s3://$b/lab/readme.txt" >/dev/null
done
echo "s3 lab buckets ready"
