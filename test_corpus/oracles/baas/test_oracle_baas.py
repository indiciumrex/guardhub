"""Unit tests of the baas oracle's rules (python -m pytest test_corpus/oracles/baas, needs PyJWT).

Tokens are built here from the documented claim shapes (Supabase JWT claims reference), so nothing
key-shaped is committed and nothing comes from the scanner or labfixture.
"""

from __future__ import annotations

import base64
import json
import os
import random
import string
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oracle_baas as o  # noqa: E402

RNG = random.Random(7)


def seg(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def tok(claims: dict, alg: str = "HS256", sig_len: int = 32) -> str:
    sig = base64.urlsafe_b64encode(bytes(RNG.randrange(256) for _ in range(sig_len))).rstrip(b"=").decode()
    return f"{seg({'alg': alg, 'typ': 'JWT'})}.{seg(claims)}.{sig}"


def key(role: str, exp: int | None = 2_015_000_000, iss: str = "supabase") -> str:
    c = {"iss": iss, "ref": "".join(RNG.choices(string.ascii_lowercase, k=20)), "role": role, "iat": 1_700_000_000}
    if exp is not None:
        c["exp"] = exp
    return tok(c)


def found(text: str) -> set[str]:
    keys: set[str] = set()
    o.scan(text, "https://x.lab.test/app.js", keys, [])
    return {k.rsplit("#", 1)[1] for k in keys}


def test_service_role_is_found():
    assert found(f'createClient(u, "{key("service_role")}")') == {"supabase_service_role_jwt"}
    assert found(f'k="{key("service_role", exp=None)}"') == {"supabase_service_role_jwt"}


def test_public_and_dead_tokens_are_not():
    for t in (key("anon"), key("authenticated"), key("service_role", exp=1_600_000_000),
              key("service_role", iss="https://abc.supabase.co/auth/v1"), tok({"role": "service_role", "iss": "supabase"}, alg="none")):
        assert found(f'k="{t}"') == set(), t
    short = tok({"role": "service_role", "iss": "supabase"}, sig_len=16)
    assert found(f'k="{short}"') == set()
    assert found('k="eyJ' + "".join(RNG.choices(string.ascii_letters, k=40)) + ".eyJabcdefghijkl.mnopqrstuvwxyzABCD" + '"') == set()


def test_secret_key_and_lookalikes():
    real = "sb_secret_" + "".join(RNG.choices(string.ascii_letters + string.digits, k=31))
    assert found(f'k="{real}"') == {"supabase_secret_key"}
    for fake in ("sb_secret_...", "sb_secret_" + "x" * 28, "sb_secret_your_secret_key_here", "sb_secret_short1A"):
        assert found(f'k="{fake}"') == set(), fake
    pub = "sb_publishable_" + "".join(RNG.choices(string.ascii_letters + string.digits, k=31))
    assert found(f'k="{pub}"') == set()


def test_glued_tokens_are_not_keys():
    t = key("service_role")
    assert found("a." + t) == set()


def test_access_token_and_lookalikes():
    hexes = "".join(RNG.choices("0123456789abcdef", k=40))
    for prefix in ("sbp_", "sbp_oauth_", "sbp_v0_"):
        assert found(f'k="{prefix}{hexes}"') == {"supabase_access_token"}, prefix
    sample = "".join(f"{i:02d}" for i in range(1, 21))  # the CLI's sbp_0102...1920
    for fake in ("sbp_" + sample, "sbp_" + "0" * 40, "sbp_" + hexes[:39], "sbp_" + hexes + "0", "my_sbp_" + hexes):
        assert found(f'k="{fake}"') == set(), fake


def test_hasura_admin_secret() -> None:
    real = "".join(random.Random(7).choice(string.ascii_letters + string.digits) for _ in range(32))
    assert o.hasura_secrets('{"x-hasura-admin-secret": "%s"}' % real) == [real]
    assert o.hasura_secrets("h.set('X-Hasura-Admin-Secret', '%s')" % real) == [real]
    for fake in ('"myadminsecretkey"', "process.env.HASURA_SECRET", '`${s}`', '"short1"', '"aaaaaaaaaaaaaaaa"'):
        assert o.hasura_secrets('{"x-hasura-admin-secret": %s}' % fake) == []
    assert o.hasura_secrets('{"x-hasura-role": "%s"}' % real) == []
