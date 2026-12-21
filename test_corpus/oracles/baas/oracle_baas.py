"""Independent ground truth for baas_config (CI's header-truth job, via oracles/headers/run.sh).

    python3 oracle_baas.py ORIGIN [ORIGIN ...]   -> JSON on stdout: {origin: {baas_keys, notes}}

Written from the providers' documentation, not from the scanner (nothing here shares code with it):
  - Supabase, "Understanding API keys" (supabase.com/docs/guides/api/api-keys): secret keys start
    with sb_secret_, publishable keys with sb_publishable_; the legacy keys are long-lived JWTs,
    anon (publishable, low privilege) and service_role (secret, elevated privilege); "A secret
    key doesn't work in a browser" and must never be in one.
  - Supabase, "JWT Claims Reference" (supabase.com/docs/guides/auth/jwt-fields): anon and
    service_role tokens carry iss "supabase", a project ref, role, iat and exp; role values are
    anon, authenticated and service_role ("Never expose service role tokens to client-side code").
  - Supabase CLI, apps/cli/src/auth/access-token.ts (github.com/supabase/cli): an account access token
    is ^sbp_(oauth_|v0_)?[a-f0-9]{40}$; its own error message shows sbp_0102...1920, a made-up value.
  - Firebase, "Learn about using and managing API keys for Firebase"
    (firebase.google.com/docs/projects/api-keys): "API keys for Firebase services are OK to include
    in code"; data is protected by Security Rules and App Check. So Firebase config is never a key.
  - RFC 7519 / RFC 7518: a JWS compact token is three base64url segments; HS256/384/512 MACs are
    32/48/64 bytes, ES256/384/512 signatures 64/96/132 bytes, RS/PS signatures at least 256 bytes.

Mechanics: curl fetches the home page (at most 3 same-host redirects) and every same-origin
<script src> (Python's HTML parser), with the scanner's documented limits (the first 10 script tags,
at most 6 same-origin fetches); each fetched script's source map (SourceMap / X-SourceMap header,
else the last sourceMappingURL comment in its last 4 KiB; same-origin, non-data:, at most 256 KiB,
version 3) contributes its sourcesContent. Every body is tokenised on characters a key cannot
contain; a JWT candidate is decoded by PyJWT (pinned in the Dockerfile; signature not verified,
exp verified by PyJWT itself). Nothing is ever sent to Supabase or Firebase.

Keys: "supabase_service_role_key_exposed:<url>#<rule>", the scanner's evidence location (rule is
supabase_service_role_jwt or supabase_secret_key), and
"supabase_access_token_exposed:<url>#supabase_access_token"; <url> is the source map's URL for a key found in
reconstructed source.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import jwt  # PyJWT

KEY = "supabase_service_role_key_exposed"
TOKEN_KEY = "supabase_access_token_exposed"
HASURA_KEY = "hasura_admin_secret_exposed"
# Hasura (docs: auth/authentication/admin-secret-access): the admin secret bypasses every permission and must never
# be in front-end code. A literal given to its header in code a browser runs: name, then ":" or ",", then a quoted
# value without spaces or template syntax, 12 to 256 characters.
HASURA_HEADER = "x-hasura-admin-secret"
HASURA_FAKE = ("your", "secret", "admin", "example", "change", "xxx", "placeholder", "replace", "password", "hasura",
               "insert", "todo", "dummy", "sample", "test", "<", ">", "{", "}", "$", "process.env", "import.meta")
MAX_TAGS, MAX_FETCHES = 10, 6  # docs/checks/baas_config.md (the js_secrets surface)
BODY_CAP = 256 * 1024
# characters that can belong to a JWT or an sb_ key; everything else separates tokens
TOKEN_RE = re.compile(r"[A-Za-z0-9_\-.=]+")
SMAP_RE = re.compile(r"(?m)^[ \t]*//[#@] sourceMappingURL=([^\s'\"]+)\s*$")
# RFC 7518 signature sizes in bytes (minimum for RSA)
SIG_BYTES = {"HS256": 32, "HS384": 48, "HS512": 64, "ES256": 64, "ES384": 96, "ES512": 132}
FAKE_WORDS = ("your", "example", "here", "placeholder", "xxxx", "dummy", "fake", "redacted", "changeme", "...")


def same_host_hop(src: str, dst: str) -> bool:
    a, b = urlparse(src), urlparse(dst)
    if b.scheme not in ("http", "https") or (a.hostname or "").lower() != (b.hostname or "").lower():
        return False
    if a.scheme == "https" and b.scheme == "http":
        return False
    return True


def fetch(url: str, dest: str, hdr: str) -> tuple[int, str, str, dict]:
    for _ in range(4):
        out = subprocess.run(["curl", "-sS", "-k", "--max-time", "15", "-o", dest, "-D", hdr,
                              "-w", "%{http_code} %{redirect_url} %{content_type}", url],
                             capture_output=True, text=True)
        if out.returncode not in (0, 23, 63):
            return 0, "", url, {}
        code, _, rest = out.stdout.partition(" ")
        loc, _, ctype = rest.partition(" ")
        st = int(code or 0)
        if st in (301, 302, 303, 307, 308) and loc and same_host_hop(url, loc):
            url = loc
            continue
        headers: dict[str, str] = {}
        try:
            with open(hdr, encoding="utf-8", errors="replace") as f:
                for line in f:
                    if ":" in line and not line.startswith("HTTP/"):
                        k, _, v = line.partition(":")
                        headers[k.strip().lower()] = v.strip()
        except OSError:
            pass
        return st, ctype, url, headers
    return 0, "", url, {}


class Scripts(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.src: list[str] = []
        self.inline: list[str] = []  # text of the inline <script> elements (code a browser runs, not page text)
        self._script = False

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self._script = True
            for k, v in attrs:
                if k == "src" and v:
                    self.src.append(v)

    def handle_endtag(self, tag):
        if tag == "script":
            self._script = False

    def handle_data(self, data):
        if self._script:
            self.inline.append(data)


def b64url(seg: str) -> bytes | None:
    try:
        return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))
    except (binascii.Error, ValueError):
        return None


def service_role_jwt(tok: str, notes: list) -> bool:
    """A Supabase service_role API key per the JWT claims reference, unexpired, properly signed-sized."""
    parts = tok.split(".")
    if len(parts) != 3 or not all(parts[:2]):
        return False
    try:
        header = jwt.get_unverified_header(tok)
        claims = jwt.decode(tok, options={"verify_signature": False, "verify_exp": True,
                                          "verify_aud": False, "verify_iat": False, "verify_nbf": False})
    except jwt.ExpiredSignatureError:
        notes.append("expired JWT ignored")
        return False
    except jwt.PyJWTError:
        return False
    alg = str(header.get("alg", ""))
    if not alg or alg.lower() == "none":
        return False
    if claims.get("role") != "service_role" or claims.get("iss") != "supabase":
        if claims.get("role") in ("anon", "authenticated"):
            notes.append(f"Supabase {claims['role']} JWT (public by design) ignored")
        return False
    sig = b64url(parts[2].rstrip("="))
    if sig is None:
        return False
    need = SIG_BYTES.get(alg, 256 if alg[:2] in ("RS", "PS") else 32)
    return len(sig) >= need


def secret_key(tok: str) -> bool:
    """An sb_secret_ key: the documented prefix plus a random-looking remainder (no placeholder)."""
    rest = tok[len("sb_secret_"):].rstrip("=.")
    if len(rest) < 20 or any(w in rest.lower() for w in FAKE_WORDS):
        return False
    if re.search(r"(.)\1{3}", rest):
        return False
    classes = sum(bool(re.search(p, rest)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]"))
    return classes >= 2 and len(set(rest)) >= 12


def access_token(tok: str) -> bool:
    """An account access token: the CLI's documented shape, with a value that can be random hex."""
    m = re.fullmatch(r"sbp_(?:oauth_|v0_)?([0-9a-f]{40})", tok)
    return bool(m) and not m.group(1).isdigit() and len(set(m.group(1))) >= 8


def scan(text: str, url: str, keys: set, notes: list) -> None:
    for tok in TOKEN_RE.findall(text):
        tok = tok.strip(".=")
        if tok.startswith("sb_secret_"):
            if secret_key(tok):
                keys.add(f"{KEY}:{url}#supabase_secret_key")
        elif tok.startswith("sbp_"):
            if access_token(tok):
                keys.add(f"{TOKEN_KEY}:{url}#supabase_access_token")
        elif tok.startswith("sb_publishable_"):
            notes.append(f"Supabase publishable key in {url} (public by design) ignored")
        elif tok.startswith("AIza"):
            notes.append(f"Google/Firebase browser API key in {url} (public by design) ignored")
        elif tok.count(".") == 2 and tok.startswith("eyJ"):
            if service_role_jwt(tok, notes):
                keys.add(f"{KEY}:{url}#supabase_service_role_jwt")


def hasura_secrets(code: str) -> list[str]:
    """Literal values given to Hasura's admin-secret header in JavaScript, found by walking the text (not a regex)."""
    out, low, i = [], code.lower(), 0
    while (i := low.find(HASURA_HEADER, i)) >= 0:
        j = i + len(HASURA_HEADER)
        i = j
        if i - len(HASURA_HEADER) == 0 or code[i - len(HASURA_HEADER) - 1] not in "\"'`" or j >= len(code) or code[j] not in "\"'`":
            continue
        k = j + 1
        while k < len(code) and code[k] in " \t\r\n":
            k += 1
        if k >= len(code) or code[k] not in ":,":
            continue
        k += 1
        while k < len(code) and code[k] in " \t\r\n":
            k += 1
        if k >= len(code) or code[k] not in "\"'`":
            continue
        end = k + 1
        while end < len(code) and code[end] not in "\"'`" and not code[end].isspace() and code[end] != "\\":
            end += 1
        value = code[k + 1:end]
        if end < len(code) and code[end] in "\"'`" and 12 <= len(value) <= 256:
            lv = value.lower()
            if not any(w in lv for w in HASURA_FAKE) and len(set(value)) >= 8 and entropy(value) >= 3:
                out.append(value)
    return out


def entropy(s: str) -> float:
    import math
    return -sum(s.count(c) / len(s) * math.log2(s.count(c) / len(s)) for c in set(s))


def source_map_text(scratch: str, tag: str, body: bytes, script_url: str, headers: dict, notes: list) -> tuple[str, str] | None:
    ref = headers.get("sourcemap") or headers.get("x-sourcemap") or ""
    if not ref:
        m = SMAP_RE.findall(body[-4096:].decode("utf-8", "replace"))
        ref = m[-1] if m else ""
    ref = ref.strip()
    if not ref or ref.startswith("data:"):
        return None
    map_url = urljoin(script_url, ref).split("#")[0]
    pm, ps = urlparse(map_url), urlparse(script_url)
    if (pm.scheme, pm.netloc.lower()) != (ps.scheme, ps.netloc.lower()):
        return None
    path = os.path.join(scratch, tag + ".map")
    st, _, _, _ = fetch(map_url, path, path + ".hdr")
    if st != 200 or os.path.getsize(path) > BODY_CAP:
        notes.append(f"source map {map_url}: HTTP {st} or over 256 KiB, not read")
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            sm = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(sm, dict) or sm.get("version") != 3:
        return None
    srcs = [c for c in (sm.get("sourcesContent") or []) if isinstance(c, str) and c.strip()]
    return (map_url, "\n".join(srcs)) if srcs else None


def truth(origin: str) -> dict:
    keys: set[str] = set()
    notes: list[str] = []
    scratch = tempfile.mkdtemp()
    try:
        home = os.path.join(scratch, "f0.html")
        st, ctype, page, _ = fetch(origin + "/", home, home + ".hdr")
        if st == 0:
            return {"baas_keys": [], "notes": [f"fetch failed (baas oracle): {origin}/"]}
        notes.append(f"GET / -> {st} {page}")
        if st != 200 or "html" not in ctype.lower():
            return {"baas_keys": [], "notes": notes}
        with open(home, "rb") as f:
            html = f.read()
        scan(html.decode("utf-8", "replace"), page, keys, notes)
        p = Scripts()
        p.feed(html.decode("utf-8", "replace"))
        if hasura_secrets("\n".join(p.inline)):
            keys.add(f"{HASURA_KEY}:{page}#hasura_admin_secret")
        base = urlparse(page)
        fetched = 0
        for i, src in enumerate(p.src[:MAX_TAGS], 1):
            if fetched == MAX_FETCHES:
                break
            u = urljoin(page, src.strip()).split("#")[0]
            pu = urlparse(u)
            if (pu.scheme, pu.netloc.lower()) != (base.scheme, base.netloc.lower()):
                continue
            fetched += 1
            path = os.path.join(scratch, f"f{i}.js")
            s, ct, final, hdrs = fetch(u, path, path + ".hdr")
            if s != 200 or "html" in ct.lower() or not os.path.exists(path):
                continue
            with open(path, "rb") as f:
                body = f.read()
            scan(body.decode("utf-8", "replace"), u, keys, notes)
            if hasura_secrets(body.decode("utf-8", "replace")):
                keys.add(f"{HASURA_KEY}:{u}#hasura_admin_secret")
            sm = source_map_text(scratch, f"f{i}", body, final, hdrs, notes)
            if sm:
                scan(sm[1], sm[0], keys, notes)
                if hasura_secrets(sm[1]):
                    keys.add(f"{HASURA_KEY}:{sm[0]}#hasura_admin_secret")
        return {"baas_keys": sorted(keys), "notes": sorted(set(notes), key=notes.index)}
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    print(json.dumps({o: truth(o.rstrip("/")) for o in sys.argv[1:]}, indent=1))
