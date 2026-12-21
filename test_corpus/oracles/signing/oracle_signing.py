"""Independent ground truth for weak_signing_keys (Gate L, CI header-truth). Lab origins only.

    python3 oracle_signing.py ORIGIN [ORIGIN ...] > signing.json

The judge is badsecrets (Black Lantern Security), unmodified: its own list of known keys and, underneath,
the frameworks' own code (Django's signing module, flask-unsign/itsdangerous, PyJWT); Rack 2 cookies through its
rack2 verifier (see rack_signed). Nothing here comes
from the scanner. Read: the cookies set by the home page and by the login page it links to, the check's
declared scope.

Output (merged by oracles/headers/compare.py): {origin: {"signing_keys": ["<key>:<cookie>"], "notes": [...]}}.
"""

from __future__ import annotations

import json
import re
import ssl
import sys
import urllib.error
import urllib.request
from concurrent.futures import ProcessPoolExecutor
from html.parser import HTMLParser
from urllib.parse import unquote_plus, urljoin, urlparse

from badsecrets.modules.passive.django_signedcookies import DjangoSignedCookies
from badsecrets.modules.passive.express_signedcookies_cs import ExpressSignedCookies_CS
from badsecrets.modules.passive.express_signedcookies_es import ExpressSignedCookies_ES
from badsecrets.modules.passive.flask_signedcookies import Flask_SignedCookies
from badsecrets.modules.passive.generic_jwt import Generic_JWT
from badsecrets.modules.passive.rack2_signedcookies import Rack2_SignedCookies

TLS = ssl._create_unverified_context()  # noqa: S323 (cookies, not certificates, are judged)
TLS.minimum_version = ssl.TLSVersion.TLSv1
TLS.set_ciphers("DEFAULT@SECLEVEL=0")
LOGIN_WORDS = {"login", "log-in", "signin", "sign-in"}


class SameHost(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201
        if urlparse(newurl).hostname != urlparse(req.full_url).hostname:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(SameHost, urllib.request.HTTPSHandler(context=TLS))


def fetch(url: str) -> tuple[str, int, list[str], str]:
    try:
        r = OPENER.open(url, timeout=15)
    except urllib.error.HTTPError as e:
        r = e
    body = r.read(262144).decode("utf-8", "replace")
    return r.geturl() or url, r.status, r.headers.get_all("Set-Cookie") or [], body


class Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self.hrefs += [v for k, v in attrs if k == "href" and v]


def login_url(home: str, body: str) -> str | None:
    p = Links()
    p.feed(body)
    for href in p.hrefs:
        u = urlparse(urljoin(home, href))
        words = set(re.split(r"[/_.]", u.path.lower()))
        if u.netloc == urlparse(home).netloc and u.path != urlparse(home).path and words & LOGIN_WORDS:
            return u._replace(fragment="").geturl()
    return None


def judge_cookies(raws: list[str]) -> dict[str, str]:
    cookies = {}
    for raw in raws:
        name, _, value = raw.split(";", 1)[0].partition("=")
        cookies[name.strip()] = value.strip().strip('"')
    found = {}
    for name, value in cookies.items():
        if Generic_JWT().check_secret(value.removeprefix("Bearer%20")):
            found[name] = "jwt_key_known"
        elif Flask_SignedCookies().check_secret(value) or DjangoSignedCookies().check_secret(value):
            found[name] = "session_key_known"
        elif ExpressSignedCookies_ES().check_secret(value):
            found[name] = "session_id_key_known"
        elif rack_signed(value):
            found[name] = "session_key_known"
        elif f"{name}.sig" in cookies and ExpressSignedCookies_CS().check_secret(
            f"{name}={value}", cookies[f"{name}.sig"]
        ):
            found[name] = "session_key_known"
    return found


def rack_signed(value: str) -> bool:
    """Rack 2 / Rails 3 "data--hexdigest" cookies, judged by badsecrets' own rack2() verifier and its own key files.
    Its check_secret() is not used: its identify pattern accepts only the URL-escaped cookie, but Rack signs the
    unescaped data, so the escaped value never verifies. The value is unescaped first (as a browser keeps it)."""
    v = unquote_plus(value)
    if "--" not in v or len(v.rsplit("--", 1)[1]) != 40:
        return False
    m = Rack2_SignedCookies()
    return any(
        m.rack2(v, line.rstrip())
        for line in m.load_resources(["rails_secret_key_base.txt", "top_250000_passwords.txt", "rack_secret_keys.txt"])
    )


def judge(origin: str) -> dict:
    try:
        home, status, raws, body = fetch(origin + "/")
        found = judge_cookies(raws)
        notes = [f"signing: {len(raws)} cookies on /"]
        login = login_url(home, body) if status == 200 else None
        if login:
            _, _, raws, _ = fetch(login)
            found |= judge_cookies(raws)
            notes.append(f"signing: {len(raws)} cookies on {urlparse(login).path}")
    except Exception as e:  # noqa: BLE001 (reported, and it fails the comparison)
        return {"signing_keys": [], "notes": [f"fetch failed (signing oracle): {type(e).__name__}: {e}"]}
    notes += [f"badsecrets knows the key that signed {n}" for n in sorted(found)]
    return {"signing_keys": sorted(f"{k}:{n}" for n, k in found.items()), "notes": notes}


if __name__ == "__main__":
    origins = sys.argv[1:]
    with ProcessPoolExecutor() as pool:
        results = list(pool.map(judge, origins))
    json.dump(dict(zip(origins, results, strict=True)), sys.stdout, indent=1)
