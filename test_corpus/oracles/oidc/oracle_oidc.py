"""Independent ground truth for oidc_config (CI's header-truth job, via oracles/headers/run.sh). Lab origins only.

    python3 oracle_oidc.py ORIGIN [ORIGIN ...] > oidc.json

Written from the standards, not from the scanner (nothing here shares code with it):

    oidc_private_key_published  jwcrypto imports the key, signs with it, and a copy holding only the published
                                public members must verify the signature. A key of type oct is the secret itself
                                (RFC 7518 section 6.4); it must sign and verify an HS256 token.
    oidc_weak_signing_key       OpenSSL's size of the RSA modulus (through cryptography) is under 2048 bits
                                (RFC 7518 section 3.3); keys for encryption only are another matter
    oidc_endpoint_insecure      any member whose name ends in _endpoint or _uri and whose value is an http:// address
                                that is not this computer (OpenID Connect Discovery 1.0 section 3, RFC 8414 section 2)
    oidc_pkce_s256_missing      a list of PKCE methods without S256 (RFC 7636 section 4.2)
    oidc_alg_none_advertised    "none" in a token/introspection/revocation endpoint auth signing algorithm list
                                (OpenID Connect Discovery 1.0 section 3, RFC 8414 section 2: it must not be there)
The document is looked for at the two standard addresses, then at Keycloak's default realm (/realms/master and its
pre-17 /auth/realms/master address), in that order.

Only a document whose issuer names the same host counts (Discovery section 4.3: the issuer must be the address
the document was found under; the scheme may differ, which is what a wrong proxy setup looks like).

Output (merged by oracles/headers/compare.py): {origin: {"oidc_keys": ["<key>:<path>"], "notes": [...]}}.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import ssl
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric import rsa
from jwcrypto import jwk, jws
from jwcrypto.common import JWException

DOCS = ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server",
        "/realms/master/.well-known/openid-configuration", "/auth/realms/master/.well-known/openid-configuration")
# lists of the algorithms a client may sign its own authentication with: "none" is forbidden there
# (OpenID Connect Discovery 1.0 section 3, RFC 8414 section 2)
CLIENT_AUTH_ALGS = tuple(f"{e}_endpoint_auth_signing_alg_values_supported" for e in ("token", "introspection", "revocation"))
PUBLIC = {"RSA": ("kty", "n", "e"), "EC": ("kty", "crv", "x", "y"), "OKP": ("kty", "crv", "x")}
ALG = {"RSA": "RS256", "P-256": "ES256", "P-384": "ES384", "P-521": "ES512", "Ed25519": "EdDSA", "oct": "HS256"}
TLS = ssl._create_unverified_context()  # noqa: S323 (content, not certificates, is judged)
TLS.minimum_version = ssl.TLSVersion.TLSv1
TLS.set_ciphers("DEFAULT@SECLEVEL=0")


def get(url: str):
    """The parsed JSON at url and the address it came from; None when it is no JSON object."""
    try:
        r = urllib.request.urlopen(url, timeout=20, context=TLS)  # noqa: S310
    except urllib.error.HTTPError:
        return None, url
    try:
        doc = json.loads(r.read(1 << 20))
    except ValueError:
        return None, r.url
    return (doc if isinstance(doc, dict) else None), r.url


def b64int(s: str) -> int:
    return int.from_bytes(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)), "big")


def with_primes(k: dict) -> dict:
    """RFC 7518 section 6.3.2 lets an RSA private key be published as n, e and d alone; jwcrypto wants the primes too."""
    n, e, d = (b64int(k[m]) for m in ("n", "e", "d"))
    p, q = rsa.rsa_recover_prime_factors(n, e, d)  # ValueError when d is not this key's
    more = {"p": p, "q": q, "dp": rsa.rsa_crt_dmp1(d, p), "dq": rsa.rsa_crt_dmq1(d, q), "qi": rsa.rsa_crt_iqmp(p, q)}
    return {**k, **{m: base64.urlsafe_b64encode(v.to_bytes((v.bit_length() + 7) // 8, "big")).rstrip(b"=").decode() for m, v in more.items()}}


def signs(k: dict) -> bool:
    """True when k holds a working private (or secret) key that matches its own public members."""
    kty = k.get("kty")
    alg = ALG.get(k.get("crv") or kty, "")
    if not alg or not (k.get("k") if kty == "oct" else k.get("d")):
        return False
    bare = {m: v for m, v in k.items() if m in (*PUBLIC.get(kty, ("kty",)), "d", "p", "q", "dp", "dq", "qi", "k")}
    try:
        if kty == "RSA" and "p" not in bare:
            bare = with_primes(bare)
        key = jwk.JWK(**bare)
        token = jws.JWS(b"lab")
        token.allowed_algs = [alg]
        token.add_signature(key, alg, json.dumps({"alg": alg}))
        verifier = key if kty == "oct" else jwk.JWK(**{m: k[m] for m in PUBLIC[kty]})
        check = jws.JWS()
        check.allowed_algs = [alg]
        check.deserialize(token.serialize(compact=True), verifier)
    except (JWException, ValueError, TypeError, KeyError):
        return False
    return True


def rsa_bits(k: dict) -> int:
    try:
        return rsa.RSAPublicNumbers(b64int(k["e"]), b64int(k["n"])).public_key().key_size
    except (KeyError, ValueError, TypeError, AttributeError):
        return 0


def this_computer(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def judge(doc: dict, doc_url: str) -> set[str]:
    path, out = urlsplit(doc_url).path, set()
    if doc_url.startswith("https:"):
        for name, v in doc.items():
            u = urlsplit(v) if isinstance(v, str) and name.endswith(("_endpoint", "_uri")) else None
            if u and u.scheme == "http" and u.hostname and not this_computer(u.hostname):
                out.add(f"oidc_endpoint_insecure:{path}")
    if any(isinstance(doc.get(n), list) and "none" in doc[n] for n in CLIENT_AUTH_ALGS):
        out.add(f"oidc_alg_none_advertised:{path}")
    methods = doc.get("code_challenge_methods_supported")
    if isinstance(methods, list) and methods and "S256" not in methods:
        out.add(f"oidc_pkce_s256_missing:{path}")
    return out


def judge_keys(doc: dict, url: str) -> set[str]:
    path, out = urlsplit(url).path, set()
    for k in doc.get("keys") or []:
        if not isinstance(k, dict):
            continue
        if signs(k):
            out.add(f"oidc_private_key_published:{path}")
        if k.get("kty") == "RSA" and k.get("use") != "enc" and 0 < rsa_bits(k) < 2048:
            out.add(f"oidc_weak_signing_key:{path}")
    return out


def truth(origin: str) -> dict:
    try:
        for path in DOCS:
            doc, at = get(origin + path)
            host = urlsplit(origin).hostname
            if not doc or urlsplit(str(doc.get("issuer"))).hostname != host:
                continue
            if not (doc.get("authorization_endpoint") or doc.get("token_endpoint")):
                continue
            keys = judge(doc, at)
            uri = str(doc.get("jwks_uri") or "")
            if urlsplit(uri)[:2] == urlsplit(at)[:2]:
                found, where = get(uri)
                keys |= judge_keys(found or {}, where)
            return {"oidc_keys": sorted(keys), "notes": [f"login server metadata at {path}"]}
        return {"oidc_keys": [], "notes": []}
    except (OSError, ValueError) as e:
        return {"oidc_keys": [], "notes": [f"fetch failed (oidc oracle): {origin}: {e}"]}


if __name__ == "__main__":
    with ThreadPoolExecutor(4) as pool:
        print(json.dumps(dict(zip(sys.argv[1:], pool.map(truth, sys.argv[1:]), strict=True)), indent=1))
