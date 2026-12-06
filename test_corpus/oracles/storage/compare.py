"""Compare the storage-truth oracle with the cst-* manifests' cloud_storage expectations.

    python3 compare.py ORACLE_TSV MANIFEST_DIR

Oracle rows: target, provider, label, verdict (listable | empty | denied), scope (cname | raw).
For every target in the oracle output, the set of (key, provider, bucket) the manifest expects to be
reported must equal what the oracle implies: a bucket a name under the target's own host CNAMEs to
(scope cname) that anyone may list -> bucket_listing_public (entries) or bucket_listing_public_empty
(empty); a bucket the page only links raw (scope raw) -> nothing, whatever its access.
A cst-* manifest with no oracle row is UNMEASURED. Exit 1 on any difference.
"""

from __future__ import annotations

import csv
import glob
import os
import sys

import yaml

KEY = {"listable": "bucket_listing_public", "empty": "bucket_listing_public_empty"}


def main() -> int:
    tsv, mdir = sys.argv[1], sys.argv[2]
    oracle: dict[str, set[tuple[str, str, str]]] = {}
    for row in csv.reader(open(tsv, encoding="utf-8"), delimiter="\t"):
        if len(row) == 5:
            target, provider, label, verdict, scope = row
            oracle.setdefault(target, set())
            if scope == "cname" and verdict in KEY:
                oracle[target].add((KEY[verdict], provider, label))
    bad = 0
    for path in sorted(glob.glob(os.path.join(mdir, "cst-*.yaml"))):
        m = yaml.safe_load(open(path, encoding="utf-8"))
        want = {
            (e["key"], e["params"]["provider"], e["params"]["bucket"])
            for e in m.get("expect") or []
            if e["check"] == "cloud_storage"
        }
        got = oracle.get(m["target"])
        status = "UNMEASURED" if got is None else ("ok" if got == want else "MISMATCH")
        bad += status != "ok"
        print(f"{m['target']:14} {status:10} oracle={sorted(got or [])} manifest={sorted(want)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
