"""Compare testssl.sh (tls-truth oracle) with the TLS targets' manifests.

    python3 compare.py OUT_DIR MANIFEST_DIR TARGET...

OUT_DIR holds one testssl flat JSON file per target (<target>.json, --jsonfile). tls_keys() maps
testssl's finding ids (testssl.sh 3.2 source; ids and severities quoted in the comments) to the
GuardHub finding keys of tls_cert, tls_config and tls_depth that testssl can judge on its own.
For every target, the set of those keys testssl indicates must equal the set the manifest expects,
except for keys a manifest lists under oracle_disputed (check: the owning check, location:
<origin>#<key>, why: the evidence). A target
without testssl output is UNMEASURED. Writes OUT_DIR/summary.json; exit 1 on any difference.
"""

from __future__ import annotations

import json
import os
import sys

import yaml

# GuardHub key -> owning check, for the keys this oracle compares.
COMPARED = {
    "legacy_tls_supported": "tls_cert",
    "cert_expired": "tls_cert",
    "cert_hostname_mismatch": "tls_cert",
    "cert_untrusted": "tls_cert",
    "weak_cipher_insecure": "tls_config",
    "weak_cipher_3des": "tls_config",
    "no_forward_secrecy": "tls_config",
    "chain_incomplete": "tls_config",
    "cert_weak_key": "tls_config",
    "tls13_unsupported": "tls_config",
    "sslv3_supported": "tls_config",
    "tls_compression_enabled": "tls_config",
    "weak_dh_params": "tls_config",
    "cert_weak_signature": "tls_depth",
    "cert_lifetime_too_long": "tls_depth",
    "cert_no_sct": "tls_depth",
    "ocsp_stapling_missing": "tls_depth",
}
PROBLEM = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def _base(rec_id: str) -> str:
    # several server certificates: "cert_keySize <hostCert#1>"
    return rec_id.split(" <hostCert#")[0]


def tls_keys(records: list[dict]) -> set[str]:
    """The GuardHub keys testssl's findings indicate."""
    by: dict[str, list[dict]] = {}
    for r in records:
        by.setdefault(_base(r.get("id", "")), []).append(r)

    def any_rec(rid: str, pred) -> bool:
        return any(pred(r.get("severity", ""), r.get("finding", "")) for r in by.get(rid, []))

    offered = lambda sev, fin: fin.lower().startswith("offered") or fin.lower().startswith("vulnerable")  # noqa: E731
    keys: set[str] = set()
    # SSLv2 CRITICAL "offered"; TLS1/TLS1_1 LOW "offered (deprecated)"
    if any(any_rec(p, offered) for p in ("SSLv2", "TLS1", "TLS1_1")):
        keys.add("legacy_tls_supported")
    # SSLv3 HIGH "offered" (tls_config's own key: tls_cert's crypto/tls cannot speak SSL 3.0)
    if any_rec("SSLv3", offered):
        keys.add("sslv3_supported")
    # CRIME_TLS HIGH "VULNERABLE" (MEDIUM "VULNERABLE, but not using HTTP"): the server compresses
    if any_rec("CRIME_TLS", lambda s, f: s in PROBLEM and f.upper().startswith("VULNERABLE")):
        keys.add("tls_compression_enabled")
    # DH_groups (run_fs): MEDIUM or worse for <= 1280 bits (pr_dh_quality), OK for >= 2048 and ffdhe
    if any_rec("DH_groups", lambda s, f: s in ("MEDIUM", "HIGH", "CRITICAL")):
        keys.add("weak_dh_params")
    # TLS1_3 LOW "not offered"
    if any_rec("TLS1_3", lambda s, f: f.lower().startswith("not offered")):
        keys.add("tls13_unsupported")
    # cipherlist_NULL/aNULL/EXPORT CRITICAL, cipherlist_LOW HIGH "offered"; RC4 HIGH "VULNERABLE"
    if any(any_rec(c, offered) for c in ("cipherlist_NULL", "cipherlist_aNULL", "cipherlist_EXPORT", "cipherlist_LOW")) or any_rec(
        "RC4", lambda s, f: f.upper().startswith("VULNERABLE")
    ):
        keys.add("weak_cipher_insecure")
    # cipherlist_3DES_IDEA MEDIUM "offered"
    if any_rec("cipherlist_3DES_IDEA", offered):
        keys.add("weak_cipher_3des")
    # FS MEDIUM "No ciphers supporting Forward Secrecy offered"
    if any_rec("FS", lambda s, f: s in PROBLEM and "no ciphers supporting forward secrecy" in f.lower()):
        keys.add("no_forward_secrecy")
    # cert_chain_of_trust CRITICAL "failed (<reason>)" with the lab CA added. "failed (expired)"
    # is the expiry itself (cert_expirationStatus -> cert_expired), not a second, trust finding:
    # the chain is otherwise valid, and GuardHub reports an expired certificate once.
    chain_fail = [
        r
        for r in by.get("cert_chain_of_trust", [])
        if r.get("severity") == "CRITICAL" and r.get("finding", "").strip().lower().rstrip(".") != "failed (expired)"
    ]
    if chain_fail:
        keys.add("cert_untrusted")
        if any("chain incomplete" in r.get("finding", "").lower() for r in chain_fail):
            keys.add("chain_incomplete")
    # cert_trust HIGH "certificate does not match supplied URI"
    if any_rec("cert_trust", lambda s, f: "does not match" in f.lower()):
        keys.add("cert_hostname_mismatch")
    # cert_expirationStatus CRITICAL "expired"
    if any_rec("cert_expirationStatus", lambda s, f: s == "CRITICAL" and "expired" in f.lower()):
        keys.add("cert_expired")
    # cert_keySize MEDIUM (<=1024) or worse for RSA/DSA/DH
    if any_rec("cert_keySize", lambda s, f: s in ("MEDIUM", "HIGH", "CRITICAL")):
        keys.add("cert_weak_key")
    # cert_signatureAlgorithm MEDIUM (SHA1) / CRITICAL (MD2/4/5)
    if any_rec("cert_signatureAlgorithm", lambda s, f: s in ("MEDIUM", "HIGH", "CRITICAL")):
        keys.add("cert_weak_signature")
    # cert_extlifeSpan MEDIUM (>398/825 days by issue date, >=5y) / HIGH (>=10y)
    if any_rec("cert_extlifeSpan", lambda s, f: s in ("MEDIUM", "HIGH")):
        keys.add("cert_lifetime_too_long")
    # certificate_transparency OK "yes (...)" vs INFO "<value>" without an SCT
    ct = by.get("certificate_transparency", [])
    if ct and not any(r.get("finding", "").lower().startswith("yes") for r in ct):
        keys.add("cert_no_sct")
    # OCSP_stapling LOW "not offered" (LOW only when the certificate names an OCSP responder)
    if any_rec("OCSP_stapling", lambda s, f: s == "LOW" and "not offered" in f.lower()):
        keys.add("ocsp_stapling_missing")
    return keys


def main() -> int:
    out, mdir, targets = sys.argv[1], sys.argv[2], sys.argv[3:]
    rows, bad = [], 0
    for t in targets:
        m = yaml.safe_load(open(os.path.join(mdir, f"{t}.yaml"), encoding="utf-8"))
        disputed = {(d["check"], d.get("location", "")) for d in m.get("oracle_disputed") or []}
        want = {
            e["key"]
            for e in m.get("expect") or []
            if e["key"] in COMPARED and e["check"] == COMPARED[e["key"]] and not e.get("outside")
        }
        path = os.path.join(out, f"{t}.json")
        try:
            got = tls_keys(json.load(open(path, encoding="utf-8")))
        except (OSError, ValueError):
            got = None
        if got is not None:
            # a disputed (key, origin) is excluded from both sides
            drop = {k for k, chk in COMPARED.items() if (chk, m["origin"] + "#" + k) in disputed}
            got, want = got - drop, want - drop
        status = "UNMEASURED" if got is None else ("ok" if got == want else "MISMATCH")
        bad += status != "ok"
        rows.append({"target": t, "status": status, "oracle_only": sorted((got or set()) - want),
                     "manifest_only": sorted(want - (got or set())), "agree": sorted((got or set()) & want)})
        print(f"{t:16} {status:10} agree={sorted((got or set()) & want)} oracle_only={rows[-1]['oracle_only']} manifest_only={rows[-1]['manifest_only']}")
    json.dump(rows, open(os.path.join(out, "summary.json"), "w", encoding="utf-8"), indent=1)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
