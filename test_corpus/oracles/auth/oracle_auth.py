"""Independent auth & session oracle for active_auth (Gate M). ZAP has no rule for these.

    python3 oracle_auth.py TARGET::ORIGIN::SESSION_JSON ... > auth-truth.tsv

(run.sh builds the arguments from the manifests with PyYAML on the host; the oracle itself needs
only the stdlib, so it runs in the pinned python image with no third-party packages.)

Not the scanner's code: this is a second, from-scratch implementation of the three properties.
For every manifest that runs active_auth and names a session file (which carries the lab account's
own credentials and the home marker), it:

  session_fixation     GET / for a pre-login cookie C0; POST /login (carrying C0) with the real
                       account; a finding iff the login did not rotate the cookie AND a GET of the
                       landing carrying C0 shows the home marker (the fixed id is authenticated).
  username_enumeration POST /login three times with the same wrong password — the real username,
                       then two never-registered ones — a finding iff the real answer differs from
                       the two unknown answers AND those two answer identically (the stability
                       control: a per-request nonce makes the two differ, so nothing is reported).
  reset_enumeration    the same, on a password-reset form (no password field).

Form discovery is its own: it parses the index with html.parser, taking the form with a password
input as the login form and a form whose action/id hints reset (and has no password) as the reset
form. Rows: target, key, location (scheme://host/path).
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

ABSENT1 = "gh7-absent-a1@user.gh-canary.invalid"
ABSENT2 = "gh7-absent-b2@user.gh-canary.invalid"
WRONGPASS = "gh7-not-a-valid-password-Zx9q"
RESET_HINT = re.compile(r"(?i)(reset|forgot|recover|lost[-_]?pass)")
SESS_COOKIE = re.compile(r"(?i)(session|sess|sid|phpsessid|jsessionid|auth|token|login|connect\.sid)")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # a redirect is an answer, not followed
        return None


OPENER = urllib.request.build_opener(NoRedirect)


class Form:
    def __init__(self) -> None:
        self.method = "get"
        self.action = ""
        self.ident = ""
        self.fields: list[tuple[str, str]] = []  # (name, type)
        self.has_password = False
        self.user_field = ""
        self.pass_field = ""


class FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[Form] = []
        self.cur: Form | None = None

    def handle_starttag(self, tag: str, attrs_list):
        attrs = {k: (v or "") for k, v in attrs_list}
        if tag == "form":
            self.cur = Form()
            self.cur.method = attrs.get("method", "get").lower()
            self.cur.action = attrs.get("action", "")
            self.cur.ident = " ".join(attrs.get(k, "") for k in ("id", "name", "class"))
        elif tag in ("input", "select", "textarea", "button") and self.cur is not None:
            name = attrs.get("name", "")
            typ = attrs.get("type", "text").lower()
            if typ == "password":
                self.cur.has_password = True
                if not self.cur.pass_field:
                    self.cur.pass_field = name
            self.cur.fields.append((name, typ))
            if not self.cur.user_field and name and typ in ("text", "email", "tel", ""):
                if re.search(r"(?i)(user|email|login|account|uid)", name):
                    self.cur.user_field = name

    def handle_endtag(self, tag: str):
        if tag == "form" and self.cur is not None:
            self.forms.append(self.cur)
            self.cur = None


def fetch(url: str, cookie: str | None = None, data: dict | None = None):
    headers = {}
    if cookie:
        headers["Cookie"] = cookie
    body = None
    if data is not None:
        body = urllib.parse.urlencode(data).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, headers=headers)
    try:
        with OPENER.open(req, timeout=10) as r:
            return r.status, r.getheader("Location") or "", r.headers.get_all("Set-Cookie") or [], r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Location") or "", e.headers.get_all("Set-Cookie") or [], e.read().decode("utf-8", "replace")
    except OSError:
        return 0, "", [], ""


def session_cookie(set_cookies: list[str]) -> tuple[str, str]:
    for sc in set_cookies:
        part = sc.split(";", 1)[0]
        if "=" in part:
            name, val = part.split("=", 1)
            name, val = name.strip(), val.strip()
            if val and SESS_COOKIE.search(name):
                return name, val
    return "", ""


def normalize(body: str, *drop: str) -> str:
    s = re.sub(r"(?s)<[^>]*>", " ", body)
    for d in drop:
        if d:
            s = s.replace(d, " ")
    s = s.lower()
    s = re.sub(r"[a-f0-9]{8,}", " ", s)
    s = re.sub(r"[a-z0-9_\-]{20,}", " ", s)
    s = re.sub(r"\d+", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def sig(status: int, location: str, set_cookies: list[str], body: str, user: str) -> str:
    # Set-Cookie is deliberately left out (see submitSig in auth.go): a flash/session cookie set on
    # only one error branch would otherwise read as enumeration.
    loc = urllib.parse.urlsplit(location).path if location else ""
    return f"{status}|{loc}|{normalize(body, user, ABSENT1, ABSENT2, WRONGPASS)}"


def abs_url(origin: str, action: str) -> str:
    return urllib.parse.urljoin(origin + "/", action or "/")


def check_origin(origin: str, creds: dict, marker: str):
    found = []
    st, _, _, index = fetch(origin + "/")
    if st == 0:
        return found
    fp = FormParser()
    fp.feed(index)
    login = next((f for f in fp.forms if f.has_password and f.user_field and f.pass_field), None)
    reset = next((f for f in fp.forms if not f.has_password and f.user_field
                  and (RESET_HINT.search(f.action) or RESET_HINT.search(f.ident))), None)
    user, pw = creds["username"], creds["password"]

    if login is not None:
        action = abs_url(origin, login.action)
        loc = urllib.parse.urlsplit(action)
        where = f"{loc.scheme}://{loc.netloc}{loc.path}"
        # session fixation
        _, _, pre_sc, _ = fetch(origin + "/")
        pn, pv = session_cookie(pre_sc)
        if pn:
            c0 = f"{pn}={pv}"
            lstatus, lloc, lsc, _ = fetch(action, cookie=c0, data={login.user_field: user, login.pass_field: pw})
            rn, rv = session_cookie(lsc)
            rotated = bool(rn) and not (rn == pn and rv == pv)
            landing = urllib.parse.urljoin(action, lloc) if lloc else origin + "/home"
            if urllib.parse.urlsplit(landing).netloc == loc.netloc:
                _, _, _, after = fetch(landing, cookie=c0)
                if not rotated and marker and marker in after:
                    found.append(("session_fixation", where))
        # username enumeration
        def submit(u):
            return fetch(action, data={login.user_field: u, login.pass_field: WRONGPASS})
        r0, r1, r2 = submit(user), submit(ABSENT1), submit(ABSENT2)
        s0, s1, s2 = (sig(*r[:4], user) for r in (r0, r1, r2))
        if s1 == s2 and s0 != s1:
            found.append(("username_enumeration", where))

    if reset is not None:
        action = abs_url(origin, reset.action)
        loc = urllib.parse.urlsplit(action)
        where = f"{loc.scheme}://{loc.netloc}{loc.path}"

        def rsubmit(u):
            return fetch(action, data={reset.user_field: u})
        r0, r1, r2 = rsubmit(user), rsubmit(ABSENT1), rsubmit(ABSENT2)
        s0, s1, s2 = (sig(*r[:4], user) for r in (r0, r1, r2))
        if s1 == s2 and s0 != s1:
            found.append(("reset_enumeration", where))
    return found


def main() -> int:
    for arg in sys.argv[1:]:
        target, origin, sfile = arg.split("::", 2)
        if not os.path.exists(sfile):
            continue
        s = json.load(open(sfile, encoding="utf-8"))
        creds = s.get("creds")
        if not creds or not creds.get("username"):
            continue
        marker = (s.get("a") or {}).get("marker", "")
        for key, where in check_origin(origin.rstrip("/"), creds, marker):
            print(f"{target}\t{key}\t{where}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
