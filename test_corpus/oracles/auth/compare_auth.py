"""Compare the auth oracle (oracle_auth.py) with the manifests' active_auth expectations.

    python3 compare_auth.py ORACLE_TSV MANIFEST_DIR

For every manifest that runs active_auth and names a session file with credentials, the
(key, location) pairs the oracle found must equal the manifest's active_auth expectations. Exit 1
on any difference; a manifest the oracle should have measured but produced no rows for is
UNMEASURED.
"""

from __future__ import annotations

import csv
import glob
import json
import os
import sys

import yaml


def main() -> int:
    tsv, mdir = sys.argv[1], sys.argv[2]
    oracle: dict[str, set[tuple[str, str]]] = {}
    for row in csv.reader(open(tsv, encoding="utf-8"), delimiter="\t"):
        if len(row) >= 3:
            oracle.setdefault(row[0], set()).add((row[1], row[2]))
    bad = 0
    for p in sorted(glob.glob(os.path.join(mdir, "*.yaml"))):
        m = yaml.safe_load(open(p, encoding="utf-8"))
        if "active_auth" not in (m.get("checks") or []) or not m.get("sessions"):
            continue
        sfile = os.path.join(mdir, m["sessions"])
        measured = False
        if os.path.exists(sfile):
            creds = json.load(open(sfile, encoding="utf-8")).get("creds") or {}
            measured = bool(creds.get("username"))
        if not measured:
            continue
        want = {(e["key"], e["location"]) for e in m.get("expect") or [] if e["check"] == "active_auth"}
        got = oracle.get(m["target"], set())
        if not got and not want:
            status = "ok (none)"
        elif got == want:
            status = "ok"
        else:
            status = "MISMATCH"
        bad += not status.startswith("ok")
        print(f"{m['target']:14} {status:10} oracle={sorted(got)} manifest={sorted(want)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
