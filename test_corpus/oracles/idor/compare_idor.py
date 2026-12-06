"""Compare the IDOR oracle (oracle_idor.py) with the active manifests' active_idor expectations.

    python3 compare_idor.py ORACLE_TSV MANIFEST_DIR

For every target the oracle measured, the locations it classified `cross` must equal the
manifest's active_idor expectations (outside ones included). Exit 1 on any difference; a manifest
with active_idor expectations and no oracle rows is UNMEASURED.
"""

from __future__ import annotations

import csv
import glob
import os
import sys

import yaml


def main() -> int:
    tsv, mdir = sys.argv[1], sys.argv[2]
    oracle: dict[str, set[str]] = {}
    for row in csv.reader(open(tsv, encoding="utf-8"), delimiter="\t"):
        if len(row) >= 3:
            oracle.setdefault(row[0], set())
            if row[2] == "cross":
                oracle[row[0]].add(row[1])
    bad = 0
    for p in sorted(glob.glob(os.path.join(mdir, "*.yaml"))):
        m = yaml.safe_load(open(p, encoding="utf-8"))
        want = {e["location"] for e in m.get("expect") or [] if e["check"] == "active_idor"}
        got = oracle.get(m["target"])
        if got is None and not want:
            continue
        status = "UNMEASURED" if got is None else ("ok" if got == want else "MISMATCH")
        bad += status != "ok"
        print(f"{m['target']:12} {status:10} oracle={sorted(got or [])} manifest={sorted(want)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
