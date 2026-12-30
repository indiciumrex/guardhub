"""Compare the ZAP oracle (oracle_zap.py) with the active manifests (test_corpus/active/manifests).

    python3 compare.py OUT_DIR

For every active manifest, the set of (check, location) the oracle reports for GET requests (and,
for active_forms, ZAP's XSS/SQLi alerts on POST form fields) at risk Medium or higher (CORS: only risk High, i.e. a foreign or null origin granted with
credentials; "*" or an echo without credentials is not cors_origin_reflected; XSS at risk Low is
ZAP's "reflected in a JSON response" weakness, not an HTML reflection) must equal the manifest's
expectations that are not `outside`, for every check ZAP has a rule for (active_idor: alert 10102 of ZAP's Access Control add-on,
oracle_zap_acl.py, merged into the same origin's alerts). Not counted either: an SSRF
alert at a location where ZAP also reports an External Redirect (ZAP's scan requests follow
redirects, so its callback is fetched by ZAP itself, not by the server; the redirect is counted as
active_redirect), and an oracle verdict a manifest disputes (`oracle_disputed`: check, location
and the evidence that ZAP's alert is wrong or that ZAP misses a vulnerability the source shows;
such an entry is excluded from both sides of the comparison, never from the scanner's score). Every alert not counted is listed in the summary. An
`outside` expectation (beyond what the checks declare, e.g. reachable only from JavaScript) is
listed with whether the oracle reached it; it never fails the run.

The gate is anchored to the LAB GROUND TRUTH (the manifests, written from the lab sites' source),
not to ZAP. It fails (exit 1) only when:
  * the scanner disagrees with the ground truth: any FP, FN or error of any check in the measured
    active scorecard (SCORECARD, docs/accuracy-active/scorecard.json by default);
  * ZAP confirms a ground-truth vulnerability that the scanner missed (an alert at a location the
    manifest expects and the scorecard lists as a false negative): a real miss to investigate;
  * a target has no oracle output (UNMEASURED: the oracle did not run, nothing was compared).
ZAP's own disagreements with the ground truth are ORACLE NOISE: logged in the summary (and as CI
warnings), never a failure, because the scanner's score against the ground truth decides:
  * zap_fp: a ZAP alert where the ground truth says safe (ZAP's heuristics are not deterministic:
    e.g. a boolean-SQLi guess on a bound query, a path-traversal guess on a SQL error page);
  * zap_miss: a ground-truth vulnerability ZAP did not report.

    python3 compare.py OUT_DIR [SCORECARD]

Writes OUT_DIR/summary.md and summary.json.
"""

from __future__ import annotations

import glob
import json
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
MANIFESTS = os.path.join(HERE, "..", "..", "active", "manifests")
SCORECARD = os.path.join(HERE, "..", "..", "..", "docs", "accuracy-active", "scorecard.json")
RISK_OK = {"Medium", "High"}
RISK_OK_BY_CHECK = {"active_cors": {"High"}}
ORACLE_CHECKS = {
    "active_xss",
    "active_sqli",
    "active_path_traversal",
    "active_cmdi",
    "active_ssti",
    "active_crlf",
    "active_redirect",
    "active_cors",
    "active_ssrf",
    "active_forms",
    "active_idor",
}
# ZAP's XSS and SQLi rules also attack POST form bodies; GuardHub's GET checks never send a POST,
# so a POST alert of those rules is ground truth for active_forms (the POST-form check), never
# for active_xss / active_sqli.
POST_CHECK = {"active_xss": "active_forms", "active_sqli": "active_forms"}


def load_truth(out: str) -> dict[str, dict]:
    truth: dict[str, dict] = {}
    for path in sorted(glob.glob(os.path.join(out, "zap-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():  # zap-*.json and zap-acl-*.json of one origin merge
                got = truth.setdefault(origin, {"alerts": [], "notes": []})
                got["alerts"] += t.get("alerts") or []
                got["notes"] += t.get("notes") or []
    return truth


def alert_check(a: dict) -> str:
    """The GuardHub check an alert is ground truth for (a POST XSS/SQLi alert: active_forms)."""
    if a.get("method") == "POST" and a["check"] in POST_CHECK:
        return POST_CHECK[a["check"]]
    return a["check"]


def oracle_set(
    t: dict, checks: set[str], disputed: frozenset = frozenset()
) -> set[tuple[str, str]]:
    got = set()
    redirects = {a["location"] for a in t["alerts"] if a["check"] == "active_redirect"}
    for a in t["alerts"]:
        if a.get("confidence") == "False Positive":
            continue
        if a["check"] == "active_ssrf" and a["location"] in redirects:
            continue
        if (a["check"], a["location"]) in disputed:
            continue
        check = alert_check(a)
        if a["method"] != "GET" and check == a["check"]:
            continue  # a non-GET alert counts only where it maps to active_forms
        if check not in checks or (check, a["location"]) in disputed:
            continue
        if a["risk"] not in RISK_OK_BY_CHECK.get(a["check"], RISK_OK):
            continue
        got.add((check, a["location"]))
    return got


def load_scanner(path: str) -> tuple[list[str], set[tuple[str, str, str]]]:
    """The scanner's measured disagreements with the ground truth: one line per check with any FP,
    FN or error, and every false negative as (target, check, location)."""
    with open(path, encoding="utf-8") as f:
        sc = json.load(f)
    failing, missed = [], set()
    for c in sc["checks"]:
        if c["fp"] or c["fn"] or c["errors"]:
            failing.append(f"{c['check_id']}: fp={c['fp']} fn={c['fn']} errors={c['errors']}")
        for e in c.get("false_negatives") or []:
            missed.add((e["target"], c["check_id"], e["location"]))
    return failing, missed


def main() -> int:
    out = sys.argv[1]
    truth = load_truth(out)
    scanner_failing, scanner_missed = load_scanner(sys.argv[2] if len(sys.argv) > 2 else SCORECARD)
    rows, bad = [], 0
    for path in sorted(glob.glob(os.path.join(MANIFESTS, "*.yaml"))):
        with open(path, encoding="utf-8") as f:
            m = yaml.safe_load(f)
        t = truth.get(m["origin"].rstrip("/"))
        disp = frozenset(
            (d["check"], d["location"]) for d in m.get("oracle_disputed") or []
        )
        want = (
            {
                (e["check"], e["location"])
                for e in m.get("expect") or []
                if not e.get("outside") and e["check"] in ORACLE_CHECKS
            }
            - disp
        )  # an expectation the oracle demonstrably misses is disputed the same way
        no_oracle = sorted(
            [e["check"], e["location"]]
            for e in m.get("expect") or []
            if e["check"] not in ORACLE_CHECKS
        )
        outside = {
            (e["check"], e.get("location", ""))
            for e in m.get("expect") or []
            if e.get("outside")
        }
        got = set() if t is None else oracle_set(t, set(m["checks"]), disp) - outside
        # ZAP agrees with the ground truth here, and the scanner did not find it: a real miss
        confirmed_missed = {
            (c, loc) for c, loc in got & want if (m["target"], c, loc) in scanner_missed
        }
        if t is None:
            status = "UNMEASURED"
        elif confirmed_missed:
            status = "SCANNER_MISSED"
        elif got != want:
            status = "zap_noise"
        else:
            status = "ok"
        bad += status in ("UNMEASURED", "SCANNER_MISSED")
        rows.append(
            {
                "target": m["target"],
                "status": status,
                "zap_fp": sorted(map(list, got - want)),
                "zap_miss": sorted(map(list, want - got)),
                "scanner_missed_confirmed_by_zap": sorted(map(list, confirmed_missed)),
                "agree": sorted(map(list, got & want)),
                "outside_reached_by_oracle": sorted(
                    [
                        list(o)
                        for o in outside
                        if t
                        and any(
                            (o[0], o[1]) == (alert_check(a), a["location"])
                            for a in t["alerts"]
                        )
                    ]
                ),
                "manifest_only_truth_no_oracle_rule": no_oracle,
                "oracle_disputed": [
                    [d["check"], d["location"], d["why"]]
                    for d in m.get("oracle_disputed") or []
                ],
                "oracle_not_counted": sorted(
                    [
                        a["check"],
                        a["location"],
                        a.get("risk", ""),
                        a.get("confidence", ""),
                    ]
                    for a in (t or {}).get("alerts", [])
                    if (alert_check(a), a["location"])
                    not in oracle_set(t, set(m["checks"]), disp)
                ),
                "notes": (t or {}).get("notes", ["no oracle output"]),
            }
        )
    noise = [r for r in rows if r["status"] == "zap_noise"]
    bad += bool(scanner_failing)
    lines = ["# Gate M ground truth: the scanner and OWASP ZAP vs the active manifests", "",
             "The gate is the lab ground truth (the manifests). It fails on any scanner FP/FN/error, on a",
             "ground-truth vulnerability ZAP confirms and the scanner missed, and on a target ZAP did not",
             "measure. ZAP's own disagreements with the ground truth are oracle noise: listed, never failing.", "",
             f"Scanner vs ground truth: {'; '.join(scanner_failing) or 'every check fp=0 fn=0 errors=0'}.",
             (f"{len(rows)} targets: {sum(r['status'] == 'ok' for r in rows)} agree with ZAP, {len(noise)} with "
              f"oracle noise only, {sum(r['status'] in ('UNMEASURED', 'SCANNER_MISSED') for r in rows)} failing."), "",
             "| Target | Status | Agree | ZAP only (zap_fp, noise) | Ground truth only (zap_miss, noise) | Scanner missed, ZAP confirms |",
             "|---|---|---|---|---|---|"]  # fmt: skip
    for r in rows:
        fmt = lambda xs: "<br>".join(f"{c} {loc}" for c, loc in xs) or "-"  # noqa: E731
        lines.append(
            f"| `{r['target']}` | {r['status']} | {fmt(r['agree'])} | {fmt(r['zap_fp'])} | {fmt(r['zap_miss'])} "
            f"| {fmt(r['scanner_missed_confirmed_by_zap'])} |"
        )
    text = "\n".join(lines) + "\n"
    for r in noise:  # visible on the CI run page, without failing it
        for kind in ("zap_fp", "zap_miss"):
            for c, loc in r[kind]:
                print(f"::warning title=ZAP oracle noise ({kind})::{r['target']}: {c} {loc}")
    with open(os.path.join(out, "summary.md"), "w", encoding="utf-8") as f:
        f.write(text)
    with open(os.path.join(out, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=1)
    print(text)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
