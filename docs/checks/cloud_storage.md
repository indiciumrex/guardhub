# Check `cloud_storage` — buckets the site references that anyone can list

- **Code:** `apps/scanner/internal/checks/cloud_storage.go` · tests: `cloud_storage_test.go`
- **i18n:** `checks.json` → `cloud_storage` (en, tr)
- **Module:** ships **disabled** (migration 0041). Not to be enabled before the founder approves its
  scope: it is the first passive check that contacts a host other than the verified origin (the
  referenced bucket's storage provider).
- **Finding key:** `bucket_listing_public (high)`, params `provider`, `bucket`

## Scope (conservative, by design)

1. Buckets come only from the verified site's own home page and its Content-Security-Policy header.
   No bucket name is guessed, permuted or enumerated; other accounts' buckets are never looked for.
2. Provider-shaped URLs only: AWS S3 (virtual-hosted, path-style, regional and dual-stack hosts) and
   Azure Blob Storage containers. GCS and other providers are not in this version.
3. At most 5 buckets per scan, **one** anonymous list request each, asking for a single entry
   (`list-type=2&max-keys=1`, `restype=container&comp=list&maxresults=1`), sent through the scan's
   probe client: GET only, rate limit, request budget, address guard; redirects are not followed.
   No object is downloaded; no write, ACL or permission probe is ever sent.
4. A finding needs HTTP 200 with the provider's own list document naming that bucket. 403, 404 and
   anything else are not findings (stand-ins answer a missing bucket with 403, real Azure with
   401/404/409: none of them is listing). A bucket that only serves the files the page links to is
   normal static hosting and is never reported.
5. Evidence (§9.2 masking): provider, bucket name as the site's own page shows it, and whether the
   listing returned an entry. Object names are never stored.

## Validation (Gate L)

Four hardened lab sites (`nginx/cst.conf`, like `clean.lab.test`) reference buckets on stand-ins
that **enforce** anonymous access: SeaweedFS 4.56 (S3; per-bucket anonymous grants in
`test_corpus/cloudstorage/s3.json`) and Azurite 3.38.0 (Azure container public access levels).
`cst-public` (two S3 buckets, one container: listable), `cst-objects` (objects readable, listing
denied), `cst-private`, `cst-missing`. Independent oracle (`test_corpus/oracles/storage`, CI job
`storage-truth`): an unsigned AWS CLI `list-objects-v2` per S3 bucket, and an anonymous List Blobs
call per Azure container, compared with the manifests. Every other web lab target is a
false-positive control. The lab reaches the stand-ins via `SCANNER_STORAGE_ENDPOINTS`; production
leaves it empty and uses the providers' own endpoints.
