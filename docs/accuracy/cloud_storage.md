# `cloud_storage` accuracy

Lab source revision `bd0eb6cf1fa5`. Verdict: **meets the gate**.

| Precision | Recall | Recall (all) | TP | FP | FN | FN outside | Tolerated | Targets | Clean targets | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| 100.0% | 100.0% | 100.0% | 3 | 0 | 0 | 0 | 0 | 146 | 145 | 0 |

## By finding

| Finding key | TP | FP | FN |
|---|---|---|---|
| `bucket_listing_public` | 2 | 0 | 0 |
| `bucket_listing_public_empty` | 1 | 0 | 0 |

## False positives (0)

None.

## False negatives (0)

None.

## True positives (3)

- `cst-public` / `bucket_listing_public` at `http://azurite.lab.test:10000/devstoreaccount1/public-list?restype=container&comp=list&maxresults=1`: storage-truth oracle: files.cst-public.lab.test CNAMEs to the ghlabstore account, and an anonymous List Blobs on container public-list answers with entries.
- `cst-public` / `bucket_listing_public` at `http://s3lab.lab.test:8333/gh-lab-public-list?list-type=2&max-keys=1`: storage-truth oracle: media.cst-public.lab.test CNAMEs to gh-lab-public-list, and an unsigned list request answers with a listing that has entries.
- `cst-public` / `bucket_listing_public_empty` at `http://s3lab.lab.test:8333/gh-lab-public-two?list-type=2&max-keys=1`: storage-truth oracle: pub.cst-public.lab.test CNAMEs to gh-lab-public-two, and an unsigned list request answers with an empty listing.

