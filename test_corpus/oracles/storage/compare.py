"""Compare the storage-truth oracle with the cst-* manifests' cloud_storage expectations.

    python3 compare.py ORACLE_TSV MANIFEST_DIR

For every target in the oracle output, the set of buckets the manifest expects to be reported
(bucket_listing_public, by provider + bucket) must equal the set the oracle found listable.
A cst-* manifest with no oracle row is UNMEASURED. Exit 1 on any difference.
"""

from __future__ import annotations

import csv
import glob
import os
import sys

import yaml


def main() -> int:
    tsv, mdir = sys.argv[1], sys.argv[2]
    oracle: dict[str, set[tuple[str, str]]] = {}
    for row in csv.reader(open(tsv, encoding="utf-8"), delimiter="\t"):
        if len(row) == 4:
            target, provider, label, verdict = row
            oracle.setdefault(target, set())
            if verdict == "listable":
                oracle[target].add((provider, label))
    bad = 0
    for path in sorted(glob.glob(os.path.join(mdir, "cst-*.yaml"))):
        m = yaml.safe_load(open(path, encoding="utf-8"))
        want = {
            (e["params"]["provider"], e["params"]["bucket"])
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
