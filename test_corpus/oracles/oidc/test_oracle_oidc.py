"""Unit tests of the oidc oracle's rules (python -m pytest test_corpus/oracles/oidc, needs jwcrypto). Keys are made here."""

from __future__ import annotations

import json
import os
import sys

from jwcrypto import jwk

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oracle_oidc as o  # noqa: E402

U = "https://x.lab.test/.well-known/openid-configuration"


def new(private: bool = True, **kw) -> dict:
    return json.loads(jwk.JWK.generate(**kw).export(private_key=private))


def keys(*ks: dict) -> set[str]:
    return {k.split(":")[0] for k in o.judge_keys({"keys": list(ks)}, "https://x.lab.test/keys")}


def test_private_keys_are_proved():
    rsa = new(kty="RSA", size=2048)
    only_d = {m: rsa[m] for m in ("kty", "n", "e", "d")}
    for k in (rsa, only_d, new(kty="EC", crv="P-256"), new(kty="OKP", crv="Ed25519"), new(kty="oct", size=256)):
        assert keys(k) == {"oidc_private_key_published"}, k["kty"]


def test_public_and_mismatched_keys_are_not():
    a, b = new(kty="RSA", size=2048), new(kty="RSA", size=2048)
    assert keys(new(private=False, kty="RSA", size=2048), new(private=False, kty="EC", crv="P-256")) == set()
    assert keys({**{m: a[m] for m in ("kty", "n", "e")}, "d": b["d"]}) == set()


def test_short_rsa_keys():
    k = new(private=False, kty="RSA", size=1024)
    assert keys(k) == {"oidc_weak_signing_key"}
    assert keys({**k, "use": "enc"}) == set()


def test_document():
    assert o.judge({"token_endpoint": "http://x.lab.test/t"}, U) == {"oidc_endpoint_insecure:/.well-known/openid-configuration"}
    assert o.judge({"issuer": "http://x.lab.test", "jwks_uri": "http://localhost/k", "token_endpoint": "https://x.lab.test/t"}, U) == set()
    assert o.judge({"code_challenge_methods_supported": ["plain"]}, U) == {"oidc_pkce_s256_missing:/.well-known/openid-configuration"}
    assert o.judge({"code_challenge_methods_supported": ["plain", "S256"]}, U) == set()
    assert o.judge({"token_endpoint_auth_signing_alg_values_supported": ["RS256", "none"]}, U) == {"oidc_alg_none_advertised:/.well-known/openid-configuration"}
    assert o.judge({"revocation_endpoint_auth_signing_alg_values_supported": ["none"]}, U) == {"oidc_alg_none_advertised:/.well-known/openid-configuration"}
    assert o.judge({"id_token_signing_alg_values_supported": ["none"], "request_object_signing_alg_values_supported": ["none"],
                    "token_endpoint_auth_methods_supported": ["none"], "token_endpoint_auth_signing_alg_values_supported": ["None"]}, U) == set()
