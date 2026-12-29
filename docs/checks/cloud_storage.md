# Check `cloud_storage` — buckets the site references that anyone can list

- **Code:** `apps/scanner/internal/checks/cloud_storage.go` · tests: `cloud_storage_test.go`
- **i18n:** `checks.json` → `cloud_storage` (en, tr)
- **Module:** ships **disabled** (migration 0041). Not to be enabled before the founder approves its
  scope: it is the first passive check that contacts a host other than the verified origin (the
  referenced bucket's storage provider).
- **Finding keys:** `bucket_listing_public` (high: the listing returned entries, so object names
  are exposed) and `bucket_listing_public_empty` (medium: listing is open but the bucket is empty
  today), params `provider`, `bucket`

## Scope (conservative, by design; founder decision 2026-12-05)

1. **Only buckets that are a CNAME of the verified domain.** Candidate names: the verified host
   itself and names under it (`<host>`, `*.<host>`, the same §9.2 scope as `subdomain_takeover`)
   that the site's own home page or Content-Security-Policy header uses. Each name's CNAME chain is
   followed through the resolver (A queries, at most 4 hops, at most 8 names). A raw provider URL
   on the page (a third party's bucket, or one not proven to be the owner's) is **never** asked,
   and neither is a name under any other host. No name is guessed, permuted or enumerated.
2. The chain must reach an AWS S3 bucket endpoint (`<bucket>.s3[-website][.<region>].amazonaws.com`),
   an Azure Blob Storage account (`<account>.blob.core.windows.net`; the container is the first
   path segment the page itself uses on that name), or Google Cloud Storage's CNAME endpoint
   (exactly `c.storage.googleapis.com`). GCS serves a CNAME only for the bucket named exactly like
   the host (Google verifies that domain's ownership before such a bucket can be created), so the
   bucket is the name itself; nothing is derived or guessed. Other providers are not in this version.
3. At most 5 buckets per scan, **one** anonymous list request each, asking for a single entry
   (`list-type=2&max-keys=1` for S3 and for GCS's XML API at `storage.googleapis.com/<bucket>`,
   `restype=container&comp=list&maxresults=1` for Azure), sent through the scan's
   probe client: GET only, rate limit, request budget, address guard; redirects are not followed.
   No object is downloaded; no write, ACL or permission probe is ever sent.
4. A finding needs HTTP 200 with the provider's own list document naming that bucket. 403, 404 and
   anything else are not findings. A bucket that only serves the files the page links to is normal
   static hosting and is never reported.
5. Evidence (§9.2 masking): the name, its CNAME chain, provider, bucket, and whether the listing
   returned an entry. Object names are never stored.

## Validation (Gate L)

Five hardened lab sites (`nginx/cst.conf`, like `clean.lab.test`). Names under four of them CNAME
(lab resolver, `dns/Corefile.res` templates) to stand-ins that **enforce** anonymous access:
SeaweedFS 4.56 (S3; per-bucket anonymous grants in `test_corpus/cloudstorage/s3.json`) and Azurite
3.38.0 (Azure container public access levels). GCS's XML API speaks the same `ListBucketResult`
as S3, so its stand-in is a SeaweedFS bucket named like the host (`gcs.cst-*.lab.test`, CNAME
`c.storage.googleapis.com`). `cst-public` (S3 with entries -> high, S3 empty -> medium, one Azure
container -> high, one GCS bucket -> high), `cst-objects` (objects readable, listing denied),
`cst-private`, `cst-missing`. `cst-raw` is the scope control: its page links raw URLs of the
listable buckets (including a path-style `storage.googleapis.com` URL) and names under another
site, so nothing may be asked or reported. Independent
oracle (`test_corpus/oracles/storage`, CI job `storage-truth`): an unsigned AWS CLI
`list-objects-v2` per S3 or GCS stand-in bucket and an anonymous List Blobs call per Azure container decide
listable / empty / denied; `buckets.tsv` records each bucket's scope (cname or raw), and the
manifests must match. Every other web lab target is a false-positive control. The lab reaches the
stand-ins via `SCANNER_STORAGE_ENDPOINTS`; production leaves it empty and uses the providers' own
endpoints.
