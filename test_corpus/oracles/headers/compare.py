"""Compare the oracles' output with the manifests' header_quality, cookie_depth, exposed_files, source_maps, js_libraries, content_signals, js_secrets, graphql_exposure, security_txt, exposed_services, weak_signing_keys, cms_exposure, form_security, baas_config, oidc_config, ssh_config, domain_registration, third_party_scripts, open_admin, http_hardening and info_leak expectations.

    python3 compare.py OUT_DIR

Reads OUT_DIR/light.json, OUT_DIR/light-relaxed.json (targets re-read with certificate checks
relaxed) and OUT_DIR/app-*.json from run.sh. For every manifest and each of those checks it
lists, the set of keys the oracle found must equal the set the manifest expects (a cookie key is
compared with its cookie name, taken from the expectation's location). A target the oracle
could not fetch at all is UNMEASURED and fails too: it cannot count as correct.

Writes OUT_DIR/summary.md and OUT_DIR/summary.json. Exit 1 on any mismatch or unmeasured
target. The oracle output itself is the evidence the manifests cite.

With LAB_SKIP_HEAVY=1 (pull requests) the heavy apps of test_corpus/heavy-apps.txt were not
started: their pairs are listed as SKIPPED and do not fail the run; pushes to main measure them.
"""

from __future__ import annotations

import glob
import json
import os
import sys
from urllib.parse import urlparse

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
MANIFESTS = os.path.join(HERE, "..", "..", "manifests")
# check -> the oracle output field(s) holding its keys. header_quality's truth is both its own
# fields: http_hardening (oracle field hard_keys) is merged into header_quality (check-ids.json
# "retired_into"), so the oracle's http_hardening verdicts are now header_quality's.
CHECKS = {"header_quality": ("keys", "hard_keys"), "cookie_depth": "cookie_keys", "exposed_files": "file_keys", "source_maps": "map_keys", "js_libraries": "js_keys", "content_signals": "content_keys", "js_secrets": "secret_keys", "graphql_exposure": "gql_keys", "security_txt": "sectxt_keys", "exposed_services": "service_keys", "weak_signing_keys": "signing_keys", "cms_exposure": "cms_keys", "form_security": "form_keys", "baas_config": "baas_keys", "oidc_config": "oidc_keys", "ssh_config": "ssh_keys", "domain_registration": "domain_keys", "third_party_scripts": "script_keys", "open_admin": "admin_keys", "info_leak": "info_keys"}
# source_maps owns source_map_exposed (apps/scanner/internal/checks/ownership.go): the files
# oracle's source-map keys are its truth, the rest stays exposed_files' truth
MAP_KEY = "source_map_exposed:"
COOKIE_KEYS = {
    "cookie_response_cacheable",
    "cookie_prefix_invalid",
    "cookie_domain_too_broad",
    "cookie_samesite_none_insecure",
    "cookie_samesite_invalid",
}


def skipped_targets() -> set[str]:
    """Heavy-app manifest targets left out of a light run (LAB_SKIP_HEAVY=1)."""
    if os.environ.get("LAB_SKIP_HEAVY") != "1":
        return set()
    with open(os.path.join(HERE, "..", "..", "heavy-apps.txt"), encoding="utf-8") as f:
        return {ln.split()[0] for ln in f if ln.strip() and not ln.startswith("#")}


def load_truth(out: str) -> dict[str, dict]:
    truth: dict[str, dict] = {}
    files = [os.path.join(out, "light.json"), *sorted(glob.glob(os.path.join(out, "app-*.json")))]
    for path in files:
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                truth.update(json.load(f))
    # exposed_files truth (oracles/files): merged field by field into the same origins
    for path in sorted(glob.glob(os.path.join(out, "files-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["file_keys"] = [k for k in t["file_keys"] if not k.startswith(MAP_KEY)]
                entry["map_keys"] = [k for k in t["file_keys"] if k.startswith(MAP_KEY)]
                entry["notes"] = entry.get("notes", []) + t["notes"]
    # js_libraries truth (oracles/js, retire.js): merged the same way
    for path in sorted(glob.glob(os.path.join(out, "js-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["js_keys"] = t["js_keys"]
                entry["notes"] = entry.get("notes", []) + [n for n in t["notes"] if not n.startswith("GET / ->")]
                if any(n.startswith("fetch failed") for n in t["notes"]):
                    entry["notes"].append("fetch failed (js oracle)")
    # content_signals truth: mixed content from Chromium (oracles/content), merged with the
    # sri_missing the header oracle took from Observatory (content_keys above)
    for path in sorted(glob.glob(os.path.join(out, "content-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["content_keys"] = sorted(set(entry.get("content_keys", [])) | set(t["content_keys"]))
                entry["notes"] = entry.get("notes", []) + t["notes"]
    # js_secrets truth (oracles/secrets, gitleaks): merged the same way
    for path in sorted(glob.glob(os.path.join(out, "secrets-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["secret_keys"] = t["secret_keys"]
                entry["notes"] = entry.get("notes", []) + [n for n in t["notes"] if not n.startswith("GET / ->")]
                if any(n.startswith("fetch failed") for n in t["notes"]):
                    entry["notes"].append("fetch failed (secrets oracle)")
    # graphql_exposure truth (oracles/graphql, its own client): "<key>:<path>" per origin
    for path in sorted(glob.glob(os.path.join(out, "gql-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["gql_keys"] = t["gql_keys"]
                entry["notes"] = entry.get("notes", []) + t["notes"]
    # security_txt truth (oracles/securitytxt, sectxt): "<key>:<path>" per origin
    for path in sorted(glob.glob(os.path.join(out, "sectxt-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["sectxt_keys"] = t["sectxt_keys"]
                entry["notes"] = entry.get("notes", []) + t["notes"]
    # exposed_services truth (oracles/services, the products' own clients): "<key>:<host:port>" per origin
    for path in sorted(glob.glob(os.path.join(out, "services-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["service_keys"] = t["service_keys"]
                entry["notes"] = entry.get("notes", []) + t["notes"]
    # weak_signing_keys truth (oracles/signing, badsecrets): "<key>:<cookie name>" per origin
    for path in sorted(glob.glob(os.path.join(out, "signing-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["signing_keys"] = t["signing_keys"]
                entry["notes"] = entry.get("notes", []) + t["notes"]
    # cms_exposure truth (oracles/cms, the products' own interfaces): "<key>:<path>" per origin
    for path in sorted(glob.glob(os.path.join(out, "cms-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["cms_keys"] = t["cms_keys"]
                entry["notes"] = entry.get("notes", []) + t["notes"]
    # open_admin truth (oracles/admin, the products' own APIs + prometheus_client): keys per origin
    for path in sorted(glob.glob(os.path.join(out, "admin-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["admin_keys"] = t["admin_keys"]
                entry["notes"] = entry.get("notes", []) + t["notes"]
    # info_leak truth (oracles/infoleak, stdlib + OWASP ZAP's passive rules): keys per origin
    for path in sorted(glob.glob(os.path.join(out, "infoleak-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["info_keys"] = t["info_keys"]
                entry["notes"] = entry.get("notes", []) + t["notes"]
    # form_security truth (oracles/forms, Chromium submitting): "<key>:<path>" per origin
    for path in sorted(glob.glob(os.path.join(out, "forms-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["form_keys"] = t["form_keys"]
                entry["notes"] = entry.get("notes", []) + t["notes"]
    # baas_config truth (oracles/baas, the provider's key formats + PyJWT): "<key>:<url>#<rule>" per origin
    for path in sorted(glob.glob(os.path.join(out, "baas-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["baas_keys"] = t["baas_keys"]
                entry["notes"] = entry.get("notes", []) + [n for n in t["notes"] if not n.startswith("GET / ->")]
    # oidc_config truth (oracles/oidc, jwcrypto + OpenSSL): "<key>:<path>" per origin
    for path in sorted(glob.glob(os.path.join(out, "oidc-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["oidc_keys"] = t["oidc_keys"]
                entry["notes"] = entry.get("notes", []) + t["notes"]
    # ssh_config truth (oracles/ssh, ssh-audit): "<key>:<host:port>" per origin
    for path in sorted(glob.glob(os.path.join(out, "ssh-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["ssh_keys"] = t["ssh_keys"]
                entry["notes"] = entry.get("notes", []) + t["notes"]
    # domain_registration and third_party_scripts truth (oracles/registry): "<key>:<domain>" per origin
    for path in sorted(glob.glob(os.path.join(out, "registry-*.json"))):
        with open(path, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                entry = truth.setdefault(origin, {"keys": [], "notes": []})
                entry["domain_keys"], entry["script_keys"] = t["domain_keys"], t["script_keys"]
                entry["notes"] = entry.get("notes", []) + t["notes"]
    relaxed = os.path.join(out, "light-relaxed.json")
    if os.path.exists(relaxed):
        with open(relaxed, encoding="utf-8") as f:
            for origin, t in json.load(f).items():
                t["notes"].insert(0, "read with certificate checks relaxed (Node refused the TLS)")
                before = truth.get(origin, {})
                if "file_keys" in before:  # the files oracle does not depend on Node's TLS
                    t["file_keys"] = before["file_keys"]
                    t["map_keys"] = before.get("map_keys", [])
                    t["notes"] += [n for n in before.get("notes", []) if not n.startswith("fetch failed")]
                if "js_keys" in before:  # nor does the js oracle (it reads with TLS relaxed)
                    t["js_keys"] = before["js_keys"]
                if "secret_keys" in before:  # nor the secrets oracle (curl -k)
                    t["secret_keys"] = before["secret_keys"]
                if "gql_keys" in before:  # nor the graphql oracle (certificates not verified)
                    t["gql_keys"] = before["gql_keys"]
                    t["notes"] += [n for n in before.get("notes", []) if n.startswith("/")]
                if "sectxt_keys" in before:  # nor the security_txt oracle (certificates not verified)
                    t["sectxt_keys"] = before["sectxt_keys"]
                if "service_keys" in before:  # nor the services oracle (it does not speak HTTPS)
                    t["service_keys"] = before["service_keys"]
                if "signing_keys" in before:  # nor the signing oracle (certificates not verified)
                    t["signing_keys"] = before["signing_keys"]
                    t["notes"] += [n for n in before.get("notes", []) if n.startswith("fetch failed (signing")]
                if "cms_keys" in before:  # nor the cms oracle (certificates not verified)
                    t["cms_keys"] = before["cms_keys"]
                    t["notes"] += [n for n in before.get("notes", []) if n.startswith("fetch failed (cms")]
                if "form_keys" in before:  # nor the forms oracle (certificate errors ignored)
                    t["form_keys"] = before["form_keys"]
                    t["notes"] += [n for n in before.get("notes", []) if n.startswith("fetch failed (forms")]
                if "baas_keys" in before:  # nor the baas oracle (curl -k)
                    t["baas_keys"] = before["baas_keys"]
                    t["notes"] += [n for n in before.get("notes", []) if n.startswith("fetch failed (baas")]
                if "oidc_keys" in before:  # nor the oidc oracle (certificate errors ignored)
                    t["oidc_keys"] = before["oidc_keys"]
                    t["notes"] += [n for n in before.get("notes", []) if n.startswith("fetch failed (oidc")]
                if "ssh_keys" in before:  # SSH has nothing to do with the site's certificate
                    t["ssh_keys"] = before["ssh_keys"]
                    t["notes"] += [n for n in before.get("notes", []) if n.startswith("fetch failed (ssh")]
                if "admin_keys" in before:  # nor the admin oracle (certificates not verified)
                    t["admin_keys"] = before["admin_keys"]
                    t["notes"] += [n for n in before.get("notes", []) if n.startswith("fetch failed (admin")]
                if "info_keys" in before:  # nor the infoleak oracle (certificates not verified)
                    t["info_keys"] = before["info_keys"]
                    t["notes"] += [n for n in before.get("notes", []) if n.startswith("fetch failed (infoleak")]
                if "domain_keys" in before:  # nor has the registry
                    t["domain_keys"], t["script_keys"] = before["domain_keys"], before["script_keys"]
                    t["notes"] += [n for n in before.get("notes", []) if n.startswith("fetch failed (registry")]
                # Chromium's mixed-content keys survive; Observatory's sri_missing is re-read relaxed
                t["content_keys"] = sorted(set(t.get("content_keys", [])) | {k for k in before.get("content_keys", []) if k != "sri_missing"})
                truth[origin] = t
    return truth


def expected_keys(manifest: dict, check: str) -> set[str]:
    keys = set()
    for e in manifest.get("expect") or []:
        if e.get("check") != check:
            continue
        loc = e.get("location") or ""
        if check == "info_leak" and e.get("outside"):
            continue  # outside the pages info_leak reads (root, one 404 probe, asset folders): no oracle key
        if check == "open_admin" and e.get("outside"):
            continue  # a product outside open_admin's declared catalogue (DVWA's setup page): no oracle key
        if check == "graphql_exposure":
            if not e.get("outside"):  # outside the check's declared GET scope: the oracle notes it, no key
                keys.add(f"{e['key']}:{urlparse(loc).path or '/'}")
        elif check in ("exposed_files", "source_maps", "security_txt", "cms_exposure", "form_security", "oidc_config") and loc:
            keys.add(f"{e['key']}:{urlparse(loc).path or '/'}")
        elif check in ("js_libraries", "js_secrets", "exposed_services", "baas_config", "ssh_config", "domain_registration", "third_party_scripts") and loc:
            keys.add(f"{e['key']}:{loc}")
        elif (check == "weak_signing_keys" or e["key"] in COOKIE_KEYS) and "#set-cookie=" in loc:
            keys.add(f"{e['key']}:{loc.split('#set-cookie=', 1)[1]}")
        else:
            keys.add(e["key"])
    return keys


def agree(check: str, got: set[str], want: set[str]) -> bool:
    """got == want, except that a source_maps expectation without a location (a path the target
    cannot pin: Jenkins puts a fresh resource hash in /static/<hash>/ at every start) stands for
    exactly one oracle map of that key that no located expectation names."""
    if got == want:
        return True
    if check != "source_maps":
        return False
    g, w = got - want, want - got
    for bare in sorted(k for k in w if ":" not in k):
        cands = [k for k in g if k.split(":", 1)[0] == bare]
        if len(cands) != 1:
            return False
        g.discard(cands[0])
        w.discard(bare)
    return not g and not w


def main() -> int:
    out = sys.argv[1]
    truth = load_truth(out)
    rows = []
    skipped = skipped_targets()
    for path in sorted(glob.glob(os.path.join(MANIFESTS, "*.yaml"))):
        with open(path, encoding="utf-8") as f:
            m = yaml.safe_load(f)
        origin = m.get("origin", "")
        t = truth.get(origin)
        for check, field in CHECKS.items():
            if check not in (m.get("checks") or []):
                continue
            want = expected_keys(m, check)
            if os.path.basename(path)[: -len(".yaml")] in skipped:
                status, got = "SKIPPED", set()
            elif t is None or any(n.startswith("fetch failed") for n in t["notes"]):
                status, got = "UNMEASURED", set()
            else:
                fields = field if isinstance(field, tuple) else (field,)
                got = set().union(*(t.get(f, []) for f in fields))
                status = "ok" if agree(check, got, want) else "MISMATCH"
            rows.append(
                {
                    "target": m["target"],
                    "check": check,
                    "origin": origin,
                    "status": status,
                    "oracle": sorted(got),
                    "manifest": sorted(want),
                    "notes": (t or {}).get("notes", ["no oracle output"]),
                }
            )

    bad = [r for r in rows if r["status"] not in ("ok", "SKIPPED")]
    n_skip = sum(r["status"] == "SKIPPED" for r in rows)
    lines = [
        "# header_quality, cookie_depth, exposed_files, js_libraries, content_signals, js_secrets, graphql_exposure, security_txt, exposed_services, weak_signing_keys, cms_exposure, form_security, baas_config, oidc_config, ssh_config, domain_registration, third_party_scripts, open_admin, http_hardening and info_leak ground truth vs manifests",
        "",
        f"{len(rows)} target/check pairs, {len(rows) - len(bad) - n_skip} agree, {len(bad)} do not"
        + (f", {n_skip} skipped (heavy apps, light run)." if n_skip else "."),
        "",
        "| Target | Check | Status | Oracle keys | Manifest keys |",
        "|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| `{r['target']}` | {r['check']} | {r['status']} | {', '.join(r['oracle']) or '-'} | {', '.join(r['manifest']) or '-'} |"
        )
    lines += ["", "## Oracle notes", ""]
    for r in rows:
        if r["check"] == "header_quality":  # one notes line per target
            lines.append(f"- `{r['target']}`: " + " · ".join(r["notes"]))
    text = "\n".join(lines) + "\n"
    with open(os.path.join(out, "summary.md"), "w", encoding="utf-8") as f:
        f.write(text)
    with open(os.path.join(out, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=1)
    print(text)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
