"""Compare the GraphQL oracle (oracle_gql.py) with the active manifests' active_graphql expectations.

    python3 compare_gql.py ORACLE_TSV MANIFEST_DIR

For every origin the oracle asked, the set of endpoints it found open (by POST or GET) must equal
the manifest's active_graphql expectations, `outside` ones included (an endpoint open only by POST
is real truth the GET-only check cannot reach: the manifest lists it as outside). An expectation
the oracle did not confirm, or an open endpoint the manifest does not list, fails the run. Exit 1
on any difference; a manifest with active_graphql expectations and no oracle rows is UNMEASURED.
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
            o, path, verdict = row[0], row[1], row[2]
            oracle.setdefault(o, set())
            if verdict == "open":
                oracle[o].add(o + path)
    bad = 0
    for p in sorted(glob.glob(os.path.join(mdir, "*.yaml"))):
        m = yaml.safe_load(open(p, encoding="utf-8"))
        o = m["origin"].rstrip("/")
        want = {e["location"] for e in m.get("expect") or [] if e["check"] == "active_graphql"}
        got = oracle.get(o)
        if got is None and not want:
            continue
        status = "UNMEASURED" if got is None else ("ok" if got == want else "MISMATCH")
        bad += status != "ok"
        print(f"{m['target']:16} {status:10} oracle={sorted(got or [])} manifest={sorted(want)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
