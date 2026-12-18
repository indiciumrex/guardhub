"""Compare the GraphQL injection oracle (oracle_gql.py) with the active manifests' active_graphql expectations.

    python3 compare_gql.py ORACLE_TSV MANIFEST_DIR

For every origin the oracle asked, the arguments it found injectable (origin + path + "?" + field.arg,
the scanner's finding location) must equal the manifest's active_graphql expectations that are not
`outside`. An `outside` expectation (an endpoint with introspection off: neither client can learn
its arguments) is lab design truth the oracle cannot confirm either; it is listed, never compared.
An injectable argument the manifest does not list, or an expectation the oracle did not confirm,
fails the run. Exit 1 on any difference; a manifest with active_graphql expectations and no oracle
rows is UNMEASURED.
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
        if len(row) >= 4:
            o, path, arg, verdict = row[0], row[1], row[2], row[3]
            oracle.setdefault(o, set())
            if verdict == "injectable":
                oracle[o].add(f"{o}{path}?{arg}")
    bad = 0
    for p in sorted(glob.glob(os.path.join(mdir, "*.yaml"))):
        m = yaml.safe_load(open(p, encoding="utf-8"))
        o = m["origin"].rstrip("/")
        mine = [e for e in m.get("expect") or [] if e["check"] == "active_graphql"]
        want = {e["location"] for e in mine if not e.get("outside")}
        outside = {e["location"] for e in mine if e.get("outside")}
        got = oracle.get(o)
        if got is None and not mine:
            continue
        status = "UNMEASURED" if got is None else ("ok" if got - outside == want else "MISMATCH")
        bad += status != "ok"
        print(f"{m['target']:16} {status:10} oracle={sorted(got or [])} manifest={sorted(want)} outside={sorted(outside)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
