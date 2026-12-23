"""Independent ground truth for subdomain_takeover on every lab target, then a comparison with the
manifests (CI's takeover-truth job).

    python3 oracle_takeover.py MANIFEST_DIR OUT_DIR

Nothing here shares code or data files with the scanner (it never reads
takeover_providers.yaml). DNS comes from BIND's dig against the lab resolver, the Certificate
Transparency answer and the provider pages from curl. The provider table below is written from
can-i-take-over-xyz's fingerprints.json ("Vulnerable" entries only) and, for the CNAMEs that file
leaves empty, from each provider's own discussion there; the scanner's documented rules decide
which entries count (docs/checks/subdomain_takeover.md):

  * names: the target host, the names CT lists under it (in scope only: the host itself or
    "*.<host>"), and the documented common labels;
  * a CNAME chain (at most 4 hops) that enters a listed provider is HIGH (unclaimed_resource)
    only on that provider's "unclaimed" answer: NXDOMAIN (asked twice) for an nxdomain provider,
    or a non-2xx page containing its fingerprint for an http provider;
  * a chain whose end does not exist, outside the owner's registrable domain and at no listed
    provider, is LOW (dangling_cname).

Writes OUT_DIR/summary.md and OUT_DIR/summary.json. Exit 1 on any mismatch.
"""

from __future__ import annotations

import glob
import json
import os
import re
import subprocess
import sys
from urllib.parse import quote, urlparse

import yaml

RESOLVER = os.environ.get("TAKEOVER_ORACLE_RESOLVER", "dns-res.lab.test")
CT = os.environ.get("TAKEOVER_ORACLE_CT", "http://ct.lab.test/")
CHECK = "subdomain_takeover"
COMMON = ["www", "blog", "docs", "help", "support", "status", "shop", "cdn", "assets", "static"]
MAX_HOPS = 4

# (name, kind, CNAME suffixes, fingerprints, fingerprints are regexes)
PROVIDERS: list[tuple[str, str, list[str], list[str], bool]] = [
    ("AWS S3", "http", ["s3.amazonaws.com", "s3-website.amazonaws.com"], ["The specified bucket does not exist"], False),
    ("Azure", "nxdomain", [
        "cloudapp.net", "cloudapp.azure.com", "azurewebsites.net", "blob.core.windows.net", "azure-api.net",
        "azurehdinsight.net", "azureedge.net", "azurecontainer.io", "database.windows.net",
        "azuredatalakestore.net", "search.windows.net", "azurecr.io", "redis.cache.windows.net",
        "servicebus.windows.net", "visualstudio.com"], [], False),
    ("Elastic Beanstalk", "nxdomain", ["elasticbeanstalk.com"], [], False),
    ("Discourse", "nxdomain", ["trydiscourse.com"], [], False),
    ("Agile CRM", "http", ["agilecrm.com"], ["Sorry, this page is no longer available."], False),
    ("Bitbucket", "http", ["bitbucket.io"], ["Repository not found"], False),
    ("Ghost", "http", ["ghost.io"], ["Failed to resolve DNS path for this host"], False),
    ("HatenaBlog", "http", ["hatenablog.com"], ["404 Blog is not found"], False),
    ("Help Juice", "http", ["helpjuice.com"], ["We could not find what you're looking for."], False),
    ("Help Scout", "http", ["helpscoutdocs.com"], ["No settings were found for this company:"], False),
    ("JetBrains", "http", ["youtrack.cloud"], ["is not a registered InCloud YouTrack"], False),
    ("Ngrok", "http", ["ngrok.io"], [r"Tunnel [a-z0-9.-]+\.ngrok\.io not found"], True),
    ("Readme.io", "http", ["readme.io"], ["The creators of this project are still working on making everything perfect!"], False),
    ("Strikingly", "http", ["s.strikinglydns.com"], ["PAGE NOT FOUND."], False),
    ("Surge.sh", "http", ["surge.sh"], ["project not found"], False),
    ("SurveySparrow", "http", ["surveysparrow.com"], ["Account not found."], False),
    ("Uberflip", "http", ["read.uberflip.com"], ["The URL you've accessed does not provide a hub."], False),
    ("Wordpress", "http", ["wordpress.com"], [r"Do you want to register [a-z0-9.-]+\.wordpress\.com\?"], True),
    ("Worksites", "http", ["worksites.net"], ["Sorry, but the website you&rsquo;re looking for doesn&rsquo;t exist."], False),
    ("Canny", "http", ["cname.canny.io"], ["There is no such company. Did you enter the right URL?"], False),
    ("Pantheon", "http", ["pantheonsite.io"], ["404 error unknown site!"], False),
    ("Pingdom", "http", ["stats.pingdom.com"], ["Sorry, couldn't find the status page"], False),
    ("Readthedocs", "http", ["readthedocs.io"], ["The link you have followed or the URL that you entered does not exist."], False),
]
S3_RE = re.compile(r"(^|\.)s3([.-][a-z0-9-]+)*\.amazonaws\.com$")


def provider_of(name: str):
    for p in PROVIDERS:
        if any(name == c or name.endswith("." + c) for c in p[2]):
            return p
        if p[0] == "AWS S3" and S3_RE.search(name):
            return p
    return None


class Dig:
    def __init__(self) -> None:
        self.asked = 0
        self.answered = 0

    def q(self, name: str, qtype: str) -> tuple[str, list[str]]:
        """(rcode, answer data of qtype records owned by name) from dig; rcode UNKNOWN on failure."""
        self.asked += 1
        out = subprocess.run(
            ["dig", "+tries=1", "+time=3", "+noall", "+answer", "+comments", f"@{RESOLVER}", name, qtype],
            capture_output=True, text=True, timeout=20,
        ).stdout
        m = re.search(r"status: ([A-Z]+)", out)
        if not m:
            return "UNKNOWN", []
        self.answered += 1
        data = []
        for line in out.splitlines():
            f = line.split()
            if len(f) >= 5 and not line.startswith(";") and f[0].rstrip(".").lower() == name and f[3] == qtype:
                data.append(" ".join(f[4:]).rstrip(".").lower())
        return m.group(1), data


def ct_names(host: str, notes: list[str]) -> list[str]:
    url = f"{CT}?q={quote('%.' + host)}&output=json"
    r = subprocess.run(["curl", "-s", "--max-time", "10", url], capture_output=True, text=True)
    try:
        rows = json.loads(r.stdout or "[]")
    except json.JSONDecodeError:
        notes.append(f"CT answer for {host} is not JSON")
        return []
    names = []
    for row in rows:
        for n in str(row.get("name_value", "")).split("\n"):
            n = n.strip().lower().removeprefix("*.")
            if n and (n == host or n.endswith("." + host)) and n not in names:
                names.append(n)
    return names


def page(name: str) -> tuple[str, int, str]:
    """First scheme that answers: (url, status, body)."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{name}/"
        r = subprocess.run(
            ["curl", "-sk", "--max-time", "8", "-o", "-", "-w", "\n%{http_code}", url],
            capture_output=True, text=True, errors="replace",
        )
        body, _, code = r.stdout.rpartition("\n")
        if code.isdigit() and code != "000":
            return url, int(code), body
    return "", 0, ""


def registrable(n: str) -> str:
    return ".".join(n.split(".")[-2:])


def truth(host: str) -> tuple[set[tuple[str, str]], list[str]]:
    d, notes, out = Dig(), [], set()
    names = [host] + [n for n in ct_names(host, notes) if n != host]
    for label in COMMON:
        n = f"{label}.{host}"
        if n not in names:
            names.append(n)
    for name in names:
        chain, cur = [], name
        for _ in range(MAX_HOPS):
            rc, cn = d.q(cur, "CNAME")
            if rc != "NOERROR" or not cn:
                break
            cur = cn[0]
            chain.append(cur)
        if not chain:
            continue
        prov = next((p for p in (provider_of(c) for c in chain) if p), None)
        end_rc, end_a = d.q(chain[-1], "A")
        if prov and prov[1] == "nxdomain":
            if end_rc == "NXDOMAIN" and d.q(chain[-1], "A")[0] == "NXDOMAIN":
                out.add(("unclaimed_resource", f"CNAME {name}"))
                notes.append(f"{name} -> {' -> '.join(chain)}: NXDOMAIN at {prov[0]}")
            continue
        if prov:
            url, code, body = page(name)
            hit = any(re.search(f, body) if prov[4] else f in body for f in prov[3])
            if url and not 200 <= code < 300 and hit:
                out.add(("unclaimed_resource", url))
                notes.append(f"{name} -> {' -> '.join(chain)}: {code} with the {prov[0]} fingerprint")
            continue
        if end_rc == "NXDOMAIN" and registrable(chain[-1]) != registrable(host):
            out.add(("dangling_cname", f"CNAME {name}"))
            notes.append(f"{name} -> {' -> '.join(chain)}: NXDOMAIN, unlisted provider")
    if d.asked and not d.answered:
        notes.append("no DNS lookup was answered")
    return out, notes


def expected(manifest: dict) -> set[tuple[str, str]]:
    return {(e["key"], e.get("location", "")) for e in manifest.get("expect") or [] if e.get("check") == CHECK}


def main() -> int:
    mdir, out_dir = sys.argv[1], sys.argv[2]
    rows, bad = [], 0
    for path in sorted(glob.glob(os.path.join(mdir, "*.yaml"))):
        m = yaml.safe_load(open(path, encoding="utf-8"))
        if CHECK not in (m.get("checks") or []) or not m.get("origin"):
            continue
        host = (urlparse(m["origin"]).hostname or "").lower()
        if not host or "." not in host or re.fullmatch(r"[\d.]+", host):
            continue
        got, notes = truth(host)
        want = expected(m)
        status = "agree" if got == want else "MISMATCH"
        bad += status != "agree"
        rows.append({
            "target": m["target"], "status": status,
            "oracle": sorted(f"{k} {loc}" for k, loc in got), "manifest": sorted(f"{k} {loc}" for k, loc in want),
            "notes": notes,
        })
    os.makedirs(out_dir, exist_ok=True)
    json.dump(rows, open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8"), indent=1)
    lines = ["# subdomain_takeover ground truth vs manifests", "",
             f"{len(rows)} targets, {bad} mismatches, {sum(bool(r['oracle']) for r in rows)} with findings.", "",
             "| target | status | oracle | manifest |", "|---|---|---|---|"]
    for r in rows:
        if r["oracle"] or r["manifest"] or r["status"] != "agree":
            lines.append(f"| `{r['target']}` | {r['status']} | {'<br>'.join(r['oracle']) or '-'} | {'<br>'.join(r['manifest']) or '-'} |")
    open(os.path.join(out_dir, "summary.md"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("\n".join(lines))
    for r in rows:
        if r["status"] != "agree":
            print(f"MISMATCH {r['target']}: oracle {r['oracle']} manifest {r['manifest']} notes {r['notes']}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
