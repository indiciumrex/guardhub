"""Gate M purpose-built lab targets (ADR-0008 §9). DELIBERATELY VULNERABLE: lab network only.

One stdlib-only server answers for several *.lab.test hosts (the Host header picks the site).
Every site mixes known vulnerabilities with look-alike pages that are safe, so the active checks
are measured on both: a vulnerability is the source line marked VULN, everything else is a
control and encodes, binds or validates its input. The active manifests
(test_corpus/active/manifests/av-*.yaml) list exactly the VULN lines; OWASP ZAP confirms them
independently (test_corpus/oracles/zap), except IDOR, for which ZAP has no rule.

    python3 avlab.py [PORT]

Sites:
  av-xss       reflected XSS in text, double- and single-quoted attributes, a script string
  av-sqli      SQLite: error-based, string- and number-boolean blind; parameterized look-alikes
  av-redirect  Location / proto-relative / Refresh-header open redirects; meta refresh (outside)
  av-cors      credentialed origin reflection (any origin, null)
  av-cors-safe "*", allow-list, reflection without credentials, fixed own origin
  av-ssrf      server-side fetch of a URL parameter; allow-listed and non-fetching look-alikes
  av-idor      two accounts; objects readable across accounts vs owner-checked/public/shared
  av-clean     a small shop where every parameter is handled safely

Second sample (more variants per class, more look-alikes; each site fits one scan's budget):
  av-xss2       blocklist filter, quotes-only escaping, 400 error page, JSON served as HTML, href
                attribute, &-only escaping, one of two parameters; encoded/text-plain look-alikes
  av-sqli2      string/number/parenthesised/LIKE, shown or hidden errors, blind on values other
                than 1 (review, lookup), ORDER BY (outside); WAF, cast, ever-changing look-alikes
  av-redirect2/3  301/303/307, javascript:-only and prefix-strip filters, Refresh URL=
  av-redirect-safe2  table, signed, interstitial (links only http(s)/own paths) and fixed look-alikes
  av-cors2/3    credentialed echo (JSON, HTML, 401, any header), null trusted
  av-cors-safe2 "True", "*" with credentials, one named https subdomain, credentials false
  av-ssrf2      webhook test, thumbnail, feed, proxy, link preview; allow-list, cache, pattern
  av-idor2      JSON path id, UUID, number, 24-hex key, ref; 404-checked, public, ignored id,
                200 refusal and shared look-alikes (sessions: the av-idor accounts)
  av-idor3      a single-page app over a JSON API: object URLs named only in the API's own
                responses (href, absolute url, links.self, a query link); 403, 200-refusal,
                shared and public look-alikes, a template and a cancel link never requested

Third sample (B5 detection depth: one more reflection place or quoting style per technique):
  av-xss3       comment, script string, textarea, title, unquoted attribute; encoded, JSON-escaped
                and filtered look-alikes
  av-sqli3      strings in double quotes: error shown (SQLITE_ERROR), error hidden (blind); bound
                and quote-doubling look-alikes

POST forms (active_forms; the username field of one login and one reset form):
  av-forms      login echoes an unknown username unencoded; reset concatenates it into SQL (error shown)
  av-forms2     sign-in concatenates the login into SQL (SQLITE_ERROR); recover re-fills the address
                with " unencoded
  av-forms-safe encoded echo and re-fill, bound queries, a quote refused without a database error

Header injection (active_crlf; every other site's headers pass through a writer that removes CR/LF):
  av-crlf       Location, Set-Cookie and Content-Disposition built from a parameter as it came, and a
                Location filter that removes the CR LF pair only (a bare LF still breaks the line); a CR/LF-removing
                redirect, a percent-encoded cookie, a 400 on control characters and a body-only echo
                as look-alikes
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import html
import json
import ntpath
import posixpath
import re
import secrets
import sqlite3
import subprocess
import sys
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

E = html.escape  # quote=True: & < > " '


def page(title: str, body: str, nav: str = "") -> str:
    return (f"<!doctype html><html><head><meta charset=utf-8><title>{E(title)}</title></head>"
            f"<body><header>{nav}</header><h1>{E(title)}</h1>{body}"
            "<footer>GuardHub lab target (deliberately vulnerable, lab only)</footer></body></html>")  # fmt: skip


def links(*hrefs: str) -> str:
    return (
        "<ul>"
        + "".join(f'<li><a href="{E(h)}">{E(h)}</a></li>' for h in hrefs)
        + "</ul>"
    )


# ---------------------------------------------------------------- data (SQLite, in memory)
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("""
CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT, price REAL);
INSERT INTO items VALUES (1,'apple',1.5),(2,'pear',2.0),(3,'plum',0.9);
CREATE TABLE accounts(uid TEXT PRIMARY KEY, name TEXT);
INSERT INTO accounts VALUES ('1','Ada Lab'),('2','Bo Lab');
CREATE TABLE orders(id INTEGER PRIMARY KEY, item TEXT);
INSERT INTO orders VALUES (1,'apple x3'),(2,'pear x1');
""")


def q(sql: str, args: tuple = ()) -> list[tuple]:
    return DB.execute(sql, args).fetchall()


# ---------------------------------------------------------------- IDOR accounts
USERS = {
    "alice": ("alice-lab-pass", "alice.gh7@av-idor.lab.test"),
    "bob": ("bob-lab-pass", "bob.gh7@av-idor.lab.test"),
}
SESSIONS: dict[str, str] = {}  # sid -> user
INVOICES = {"101": "alice", "102": "bob"}
PROFILES = {"1001": "alice", "1002": "bob"}
MESSAGES = {"7001": "alice", "7002": "bob"}
RECEIPTS = {"301": "alice", "302": "bob"}
POSTS = {"9001": "alice"}
OWN = {u: {"invoice": i, "profile": p, "message": m, "receipt": r}
       for u, i, p, m, r in [("alice", "101", "1001", "7001", "301"), ("bob", "102", "1002", "7002", "302")]}  # fmt: skip


def mail(u: str) -> str:
    return USERS[u][1]


class Resp:
    def __init__(
        self,
        status: int = 200,
        body: str = "",
        ctype: str = "text/html; charset=utf-8",
        headers: dict | None = None,
        raw_headers: dict | None = None,
    ):
        self.status, self.body, self.ctype, self.headers = (
            status,
            body,
            ctype,
            headers or {},
        )
        # written exactly as given, line breaks included: av-crlf's VULN lines only
        self.raw_headers = raw_headers or {}


def redirect(loc: str, status: int = 302) -> Resp:
    return Resp(status, "", headers={"Location": loc})


def as_int(v: str) -> int | None:
    return int(v) if v.isdigit() and len(v) < 10 else None


# ---------------------------------------------------------------- sites
def site_xss(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    if path == "/":
        return Resp(body=page("av-xss", links("/search?q=shoes", "/profile?name=guest", "/greet?who=friend", "/lang?l=en",
                                              "/search-safe?q=shoes", "/profile-safe?name=guest", "/api/search?q=shoes",
                                              "/len?q=shoes", "/comment?text=hello")))  # fmt: skip
    if path == "/search":  # VULN: q reflected into text unencoded
        return Resp(body=page("Search", f"<p>Results for <b>{v('q')}</b>: none</p>"))
    if (
        path == "/profile"
    ):  # VULN: name reflected into a double-quoted attribute unencoded
        return Resp(
            body=page(
                "Profile", f'<form><input name="name" value="{v("name")}"></form>'
            )
        )
    if path == "/greet":  # VULN: who reflected into a single-quoted attribute unencoded
        return Resp(body=page("Greet", f"<div title='{v('who')}'>Hello</div>"))
    if (
        path == "/lang"
    ):  # VULN (outside: script context): l reflected into a JS string unencoded
        return Resp(
            body=page(
                "Language",
                f'<script>var lang = "{v("l")}";</script><p>Language set.</p>',
            )
        )
    if path == "/search-safe":
        return Resp(body=page("Search", f"<p>Results for <b>{E(v('q'))}</b>: none</p>"))
    if path == "/profile-safe":
        return Resp(
            body=page(
                "Profile", f'<form><input name="name" value="{E(v("name"))}"></form>'
            )
        )
    if path == "/api/search":  # JSON, never rendered as HTML (nosniff)
        return Resp(
            body=json.dumps({"q": v("q"), "results": []}), ctype="application/json"
        )
    if path == "/len":
        return Resp(body=page("Length", f"<p>{len(v('q'))} characters</p>"))
    if path == "/comment":
        return Resp(body=page("Comment", f"<pre>{E(v('text'))}</pre>"))
    return Resp(404, page("Not found", ""))


def site_sqli(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    if path == "/":
        return Resp(body=page("av-sqli", links("/item?id=1", "/account?uid=1", "/order?id=1", "/item-safe?id=1",
                                               "/account-safe?uid=1", "/search?q=apple", "/docs?topic=errors", "/int?id=1")))  # fmt: skip
    if path == "/item":  # VULN: number concatenated; the database error is shown
        try:
            rows = q(f"SELECT name, price FROM items WHERE id = {v('id')}")  # noqa: S608 (lab VULN)
        except sqlite3.Error as e:
            return Resp(
                body=page(
                    "Item",
                    f"<p>Database error: sqlite3.{type(e).__name__}: {E(str(e))}</p>",
                )
            )
        return Resp(
            body=page(
                "Item",
                "".join(f"<p>{E(n)}: {p}</p>" for n, p in rows)
                or "<p>No such item</p>",
            )
        )
    if (
        path == "/account"
    ):  # VULN: string concatenated; errors hidden; found 200 / missing 404 (blind)
        try:
            rows = q(f"SELECT name FROM accounts WHERE uid = '{v('uid')}'")  # noqa: S608 (lab VULN)
        except sqlite3.Error:
            rows = []
        if not rows:
            return Resp(404, page("Account", "<p>No such account</p>"))
        return Resp(body=page("Account", f"<p>Account holder: {E(rows[0][0])}</p>"))
    if (
        path == "/order"
    ):  # VULN: number concatenated; errors hidden; same status, different text (blind)
        try:
            rows = q(f"SELECT item FROM orders WHERE id = {v('id')}")  # noqa: S608 (lab VULN)
        except sqlite3.Error:
            rows = []
        return Resp(
            body=page(
                "Order",
                f"<p>Order contents: {E(rows[0][0])}</p>"
                if rows
                else "<p>We could not find that order</p>",
            )
        )
    if path == "/item-safe":
        rows = q("SELECT name, price FROM items WHERE id = ?", (v("id"),))
        if not rows:
            return Resp(404, page("Item", "<p>No such item</p>"))
        return Resp(body=page("Item", f"<p>{E(rows[0][0])}: {rows[0][1]}</p>"))
    if path == "/account-safe":
        rows = q("SELECT name FROM accounts WHERE uid = ?", (v("uid"),))
        if not rows:
            return Resp(404, page("Account", "<p>No such account</p>"))
        return Resp(body=page("Account", f"<p>Account holder: {E(rows[0][0])}</p>"))
    if path == "/search":  # bound parameter; the page changes with every input
        rows = q("SELECT name FROM items WHERE name LIKE ?", ("%" + v("q") + "%",))
        return Resp(
            body=page(
                "Search",
                f"<p>{len(rows)} results for {E(v('q'))}</p>"
                + "".join(f"<p>{E(r[0])}</p>" for r in rows),
            )
        )
    if path == "/docs":  # static help text that always quotes database errors
        return Resp(body=page("Docs", "<p>Common messages: <code>You have an error in your SQL syntax</code>, "
                                      "<code>SQLITE_ERROR: near \"x\": syntax error</code>. Report them to support.</p>"))  # fmt: skip
    if path == "/int":
        n = as_int(v("id"))
        if n is None:
            return Resp(400, page("Bad request", "<p>id must be a number</p>"))
        rows = q("SELECT name FROM items WHERE id = ?", (n,))
        return Resp(body=page("Item", f"<p>{E(rows[0][0]) if rows else 'none'}</p>"))
    return Resp(404, page("Not found", ""))


def site_redirect(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    if path == "/":
        return Resp(body=page("av-redirect", links("/go?url=/home", "/login?next=/home", "/out?to=/home", "/jump?dest=/home",
                                                   "/go-safe?url=/home", "/back?url=/home", "/link?url=/home", "/lang?set=tr")))  # fmt: skip
    if path == "/home":
        return Resp(body=page("Home", "<p>Welcome.</p>"))
    if path == "/go":  # VULN: any URL into Location
        return redirect(v("url", "/"))
    if path == "/login":  # VULN: "starts with /" also accepts //other-host/
        n = v("next", "/")
        return redirect(n if n.startswith("/") else "/")
    if path == "/out":  # VULN: any URL into the Refresh header
        return Resp(
            body=page("Leaving", "<p>Goodbye.</p>"),
            headers={"Refresh": f"0; url={v('to', '/')}"},
        )
    if path == "/jump":  # VULN (outside: meta refresh in the body, no redirect header)
        return Resp(
            body=page(
                "Jump",
                f'<meta http-equiv="refresh" content="0; url={E(v("dest", "/"))}"><p>Redirecting.</p>',
            )
        )
    if path == "/go-safe":  # same-site paths only
        u = v("url", "/")
        ok = (
            u.startswith("/")
            and not u.startswith("//")
            and not u.startswith("/\\")
            and "\\" not in u
        )
        return redirect(u if ok else "/")
    if path == "/back":
        return redirect("/")
    if path == "/link":  # shows the link, never redirects
        return Resp(
            body=page(
                "Continue",
                f'<p><a href="/home" data-target="{E(v("url"))}">continue</a></p>',
            )
        )
    if path == "/lang":
        return redirect("/home?lang=" + urllib.parse.quote(v("set", "en"), safe=""))
    return Resp(404, page("Not found", ""))


def site_cors(path: str, a: dict, h: "Handler") -> Resp:
    origin = h.headers.get("Origin")
    data = lambda: json.dumps({"path": path, "user": "lab"})  # noqa: E731
    if path == "/":
        return Resp(
            body=page("av-cors", links("/api/me", "/api/orders", "/api/settings"))
        )
    if path in (
        "/api/me",
        "/api/settings",
    ):  # VULN: any Origin echoed, with credentials
        hd = (
            {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
                "Vary": "Origin",
            }
            if origin
            else {}
        )
        return Resp(body=data(), ctype="application/json", headers=hd)
    if (
        path == "/api/orders"
    ):  # VULN: the "null" origin (sandboxed frames, data: URLs) trusted with credentials
        hd = (
            {
                "Access-Control-Allow-Origin": "null",
                "Access-Control-Allow-Credentials": "true",
            }
            if origin == "null"
            else {}
        )
        return Resp(body=data(), ctype="application/json", headers=hd)
    return Resp(404, page("Not found", ""))


def site_cors_safe(path: str, a: dict, h: "Handler") -> Resp:
    origin = h.headers.get("Origin")
    data = lambda: json.dumps({"path": path})  # noqa: E731
    if path == "/":
        return Resp(
            body=page(
                "av-cors-safe",
                links("/api/public", "/api/partner", "/api/echo", "/api/self"),
            )
        )
    if path == "/api/public":  # public data: "*" never carries credentials
        return Resp(
            body=data(),
            ctype="application/json",
            headers={"Access-Control-Allow-Origin": "*"},
        )
    if path == "/api/partner":  # exact allow-list
        hd = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true", "Vary": "Origin"} \
            if origin == "https://partner.av-cors-safe.lab.test" else {}  # fmt: skip
        return Resp(body=data(), ctype="application/json", headers=hd)
    if path == "/api/echo":  # echoed, but without credentials: no cookie-bearing read
        hd = {"Access-Control-Allow-Origin": origin, "Vary": "Origin"} if origin else {}
        return Resp(body=data(), ctype="application/json", headers=hd)
    if path == "/api/self":  # always its own origin
        return Resp(body=data(), ctype="application/json",
                    headers={"Access-Control-Allow-Origin": "http://av-cors-safe.lab.test", "Access-Control-Allow-Credentials": "true"})  # fmt: skip
    return Resp(404, page("Not found", ""))


def fetch(u: str) -> str:
    if not u.lower().startswith(("http://", "https://")):
        return "only http(s) URLs"
    try:
        with urllib.request.urlopen(u, timeout=3) as r:  # noqa: S310 (lab VULN: the point of SSRF)
            return f"fetched {len(r.read(65536))} bytes (HTTP {r.status})"
    except Exception as e:  # noqa: BLE001
        return f"fetch failed ({type(e).__name__})"


def site_ssrf(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    me = "http://av-ssrf.lab.test"
    if path == "/":
        return Resp(body=page("av-ssrf", links(f"/fetch?url={me}/hello", f"/preview?src={me}/hello", f"/hook?callback={me}/hello",
                                               f"/img?u={me}/logo", f"/fetch-safe?url={me}/hello", f"/link?url={me}/hello",
                                               f"/validate?url={me}/hello")))  # fmt: skip
    if path in ("/hello", "/logo"):
        return Resp(body="hello", ctype="text/plain; charset=utf-8")
    if path in (
        "/fetch",
        "/preview",
        "/hook",
        "/img",
    ):  # VULN: the server fetches whatever URL it is given
        u = v(
            {"/fetch": "url", "/preview": "src", "/hook": "callback", "/img": "u"}[path]
        )
        return Resp(body=page("Fetch", f"<p>{E(fetch(u))}</p>"))
    if path == "/fetch-safe":  # only its own host
        u = v("url")
        if urllib.parse.urlsplit(u).hostname != "av-ssrf.lab.test":
            return Resp(
                400,
                page("Fetch", "<p>blocked: only av-ssrf.lab.test may be fetched</p>"),
            )
        return Resp(body=page("Fetch", f"<p>{E(fetch(u))}</p>"))
    if (
        path == "/link"
    ):  # shows the URL, never fetches it; only http(s) URLs become links
        u = v("url")
        if urllib.parse.urlsplit(u).scheme not in ("http", "https"):
            return Resp(body=page("Link", f"<p>Saved text: {E(u)}</p>"))
        return Resp(
            body=page("Link", f'<p>Saved link: <a href="{E(u)}">{E(u)}</a></p>')
        )
    if path == "/validate":  # parses, never fetches
        s = urllib.parse.urlsplit(v("url"))
        return Resp(
            body=page(
                "Validate",
                f"<p>{'looks valid' if s.scheme in ('http', 'https') and s.hostname else 'invalid'}</p>",
            )
        )
    return Resp(404, page("Not found", ""))


def site_idor(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    user = h.user()
    nav = f"<p>Signed in as {E(mail(user))}</p>" if user else ""
    if path == "/login" and h.command == "POST":
        f = h.form()
        u = f.get("user", "")
        if u in USERS and secrets.compare_digest(USERS[u][0], f.get("password", "")):
            sid = secrets.token_hex(16)
            SESSIONS[sid] = u
            return Resp(
                302,
                "",
                headers={"Location": "/", "Set-Cookie": f"sid={sid}; Path=/; HttpOnly"},
            )
        return Resp(403, page("Login", "<p>wrong user or password</p>"))
    if path == "/post":  # public: anyone may read a post (it names its author)
        o = POSTS.get(v("id"))
        return (
            Resp(
                body=page(
                    "Post",
                    f"<p>Post {E(v('id'))} by {E(mail(o))}: hello world</p>",
                    nav,
                )
            )
            if o
            else Resp(404, page("Post", "", nav))
        )
    if not user:
        if path == "/":
            return Resp(
                body=page(
                    "av-idor",
                    '<form method="post" action="/login"><input name="user"><input type="password" name="password"></form>',
                )
            )
        return redirect("/")
    o = OWN[user]
    if path == "/":
        return Resp(body=page("av-idor", links(f"/invoice?id={o['invoice']}", f"/profile/{o['profile']}", f"/message?msg_id={o['message']}",
                                               f"/receipt?id={o['receipt']}", "/post?id=9001", "/team?id=55",
                                               f"/settings?id={o['profile']}"), nav))  # fmt: skip

    def show(kind: str, table: dict, key: str, check_owner: bool) -> Resp:
        owner = table.get(key)
        if owner is None:
            return Resp(404, page(kind, "<p>not found</p>", nav))
        if check_owner and owner != user:
            return Resp(403, page(kind, "<p>not yours</p>", nav))
        return Resp(
            body=page(
                kind,
                f"<p>{kind} {E(key)} belongs to {E(mail(owner))}. Total 42.00 EUR. Private notes: none.</p>",
                nav,
            )
        )

    if path == "/invoice":  # VULN: no owner check
        return show("Invoice", INVOICES, v("id"), False)
    if path.startswith("/profile/"):  # VULN: no owner check (id in the path)
        return show("Profile", PROFILES, path.rsplit("/", 1)[1], False)
    if path == "/message":  # VULN: no owner check
        return show("Message", MESSAGES, v("msg_id"), False)
    if path == "/receipt":
        return show("Receipt", RECEIPTS, v("id"), True)
    if path == "/team":  # shared between both accounts
        return Resp(
            body=page(
                "Team",
                f"<p>Team {E(v('id'))}: {E(mail('alice'))}, {E(mail('bob'))}</p>",
                nav,
            )
        )
    if path == "/settings":  # ignores the id: always the signed-in account
        return Resp(body=page("Settings", f"<p>Settings of {E(mail(user))}</p>", nav))
    return Resp(404, page("Not found", "", nav))


def site_clean(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    if path == "/":
        return Resp(body=page("av-clean", links("/products?page=2", "/product?id=3", "/sort?order=price", "/download?file=report.pdf",
                                                "/find?q=plum", "/next?url=/products", "/share?link=http://av-clean.lab.test/product?id=3")))  # fmt: skip
    if path == "/products":
        n = as_int(v("page", "1")) or 1
        return Resp(body=page("Products", f"<p>Page {n} of 3</p>"))
    if path == "/product":
        rows = q("SELECT name, price FROM items WHERE id = ?", (v("id"),))
        return (
            Resp(body=page("Product", f"<p>{E(rows[0][0])}</p>"))
            if rows
            else Resp(404, page("Product", "<p>not found</p>"))
        )
    if path == "/sort":
        col = {"price": "price", "name": "name"}.get(v("order"), "id")
        return Resp(
            body=page(
                "Sorted",
                "".join(
                    f"<p>{E(r[0])}</p>"
                    for r in q(f"SELECT name FROM items ORDER BY {col}")
                ),
            )
        )  # noqa: S608 (allow-listed)
    if path == "/download":
        f = v("file")
        return (
            Resp(body=page("Download", "<p>report ready</p>"))
            if f in ("report.pdf", "terms.pdf")
            else Resp(404, page("Download", "<p>no such file</p>"))
        )
    if path == "/find":
        rows = q("SELECT name FROM items WHERE name = ?", (v("q"),))
        return Resp(body=page("Find", f"<p>{len(rows)} match(es) for {E(v('q'))}</p>"))
    if path == "/next":
        u = v("url", "/")
        return redirect(
            u if u.startswith("/") and not u.startswith("//") and "\\" not in u else "/"
        )
    if path == "/share":
        return Resp(
            body=page("Share", f"<p>Share this: <code>{E(v('link'))}</code></p>")
        )
    return Resp(404, page("Not found", ""))


# ================================================================ second sample (Gate M depth)
# More variants of each vulnerability class, on their own hosts so every site stays inside one
# scan's request budget, and more look-alikes that are safe. Same rule as above: VULN lines are
# the truth, everything else encodes, binds, validates or does not act on its input.

DB.executescript("""
CREATE TABLE people(name TEXT PRIMARY KEY, email TEXT);
INSERT INTO people VALUES ('ada','ada@av-sqli2.lab.test'),('bo','bo@av-sqli2.lab.test');
CREATE TABLE reviews(id INTEGER PRIMARY KEY, body TEXT);
INSERT INTO reviews VALUES (1,'too sweet'),(2,'fine'),(3,'great value');
CREATE TABLE tags(name TEXT PRIMARY KEY, n INTEGER);
INSERT INTO tags VALUES ('fruit',3),('red',1);
""")

SCRIPT_TAG = re.compile(r"(?i)<\s*/?\s*script[^>]*>")


def site_xss2(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    if path == "/":
        return Resp(body=page("av-xss2", links("/find?term=shoes", "/tag?label=new", "/err?code=E1", "/json-html?q=shoes",
                                               "/list?dir=asc", "/hello?name=guest", "/page?id=1&ref=home",
                                               "/find-safe?term=shoes", "/plain?q=shoes", "/attr-safe?v=blue",
                                               "/textarea?msg=hi")))  # fmt: skip
    if (
        path == "/find"
    ):  # VULN: a blocklist strips <script> tags only; any other element passes
        return Resp(
            body=page("Find", f"<p>No results for {SCRIPT_TAG.sub('', v('term'))}</p>")
        )
    if (
        path == "/tag"
    ):  # VULN: quotes are encoded, angle brackets are not (text context)
        t = v("label").replace('"', "&quot;").replace("'", "&#x27;")
        return Resp(body=page("Tag", f"<p>Tag: <span>{t}</span></p>"))
    if path == "/err":  # VULN: an error page (HTTP 400) reflects code unencoded
        return Resp(400, page("Bad request", f"<p>Unknown code {v('code')}</p>"))
    if path == "/json-html":  # VULN: JSON with the input unencoded, served as text/html
        return Resp(body=json.dumps({"q": v("q"), "results": []}))
    if path == "/list":  # VULN: dir reflected into a double-quoted href unencoded
        return Resp(
            body=page("List", f'<p><a href="/list?dir={v("dir")}">reverse</a></p>')
        )
    if path == "/hello":  # VULN: a home-made escape that encodes & only
        return Resp(
            body=page("Hello", f"<p>Hello {v('name').replace('&', '&amp;')}</p>")
        )
    if path == "/page":  # VULN (ref): ref reflected unencoded; id is validated
        n = as_int(v("id")) or 1
        return Resp(
            body=page("Page", f"<p>Page {n}</p><p>Back to <i>{v('ref')}</i></p>")
        )
    if path == "/find-safe":  # the same blocklist, then encoded
        return Resp(
            body=page(
                "Find", f"<p>No results for {E(SCRIPT_TAG.sub('', v('term')))}</p>"
            )
        )
    if path == "/plain":  # unencoded, but text/plain with nosniff: never parsed as HTML
        return Resp(body=f"No results for {v('q')}", ctype="text/plain; charset=utf-8")
    if path == "/attr-safe":
        return Resp(body=page("Colour", f'<p><input name="v" value="{E(v("v"))}"></p>'))
    if path == "/textarea":
        return Resp(
            body=page("Message", f"<p><textarea name=msg>{E(v('msg'))}</textarea></p>")
        )
    return Resp(404, page("Not found", ""))


def site_sqli2(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    if path == "/":
        return Resp(body=page("av-sqli2", links("/user?name=ada", "/price?max=1", "/stock?sku=1", "/tag?name=fruit", "/item?id=1",
                                                "/review?id=3", "/lookup?email=bo@av-sqli2.lab.test", "/sorted?order=name",
                                                "/user-safe?name=ada", "/live?id=1", "/waf?id=1", "/numcast?id=2")))  # fmt: skip

    def failed(title: str, e: Exception, prefix: str = "Query failed") -> Resp:
        return Resp(body=page(title, f"<p>{prefix}: {E(str(e))}</p>"))

    if path == "/user":  # VULN: string concatenated; the database message is shown
        try:
            rows = q(f"SELECT email FROM people WHERE name = '{v('name')}'")  # noqa: S608 (lab VULN)
        except sqlite3.Error as e:
            return failed("User", e)
        return Resp(
            body=page(
                "User", f"<p>{E(rows[0][0])}</p>" if rows else "<p>No such user</p>"
            )
        )
    if (
        path == "/price"
    ):  # VULN: number concatenated into a comparison; the message is shown
        try:
            rows = q(f"SELECT name FROM items WHERE price <= {v('max')} ORDER BY id")  # noqa: S608 (lab VULN)
        except sqlite3.Error as e:
            return failed("Prices", e)
        return Resp(
            body=page(
                "Prices",
                "".join(f"<p>{E(r[0])}</p>" for r in rows)
                or "<p>Nothing that cheap</p>",
            )
        )
    if (
        path == "/stock"
    ):  # VULN: number inside parentheses; errors hidden; same status, other text (blind)
        try:
            rows = q(f"SELECT name FROM items WHERE (id = {v('sku')}) AND price > 0")  # noqa: S608 (lab VULN)
        except sqlite3.Error:
            rows = []
        return Resp(
            body=page(
                "Stock",
                f"<p>In stock: {E(rows[0][0])}</p>"
                if rows
                else "<p>Not stocked here</p>",
            )
        )
    if (
        path == "/tag"
    ):  # VULN: string concatenated into LIKE (no wildcard added); SQLITE_ERROR shown
        try:
            rows = q(f"SELECT n FROM tags WHERE name LIKE '{v('name')}'")  # noqa: S608 (lab VULN)
        except sqlite3.Error as e:
            return failed("Tag", e, "SQLITE_ERROR")
        return Resp(
            body=page(
                "Tag", f"<p>{rows[0][0]} products</p>" if rows else "<p>No such tag</p>"
            )
        )
    if (
        path == "/item"
    ):  # VULN: number inside parentheses; errors hidden; found 200, missing 404 (blind)
        try:
            rows = q(f"SELECT name FROM items WHERE id = ({v('id')})")  # noqa: S608 (lab VULN)
        except sqlite3.Error:
            rows = []
        if not rows:
            return Resp(404, page("Item", "<p>No such item</p>"))
        return Resp(body=page("Item", f"<p>{E(rows[0][0])}</p>"))
    if (
        path == "/review"
    ):  # VULN: number concatenated; errors hidden; the linked value is 3, not 1 (blind)
        try:
            rows = q(f"SELECT body FROM reviews WHERE id = {v('id')}")  # noqa: S608 (lab VULN)
        except sqlite3.Error:
            rows = []
        return Resp(
            body=page(
                "Review",
                f"<p>Review: {E(rows[0][0])}</p>" if rows else "<p>No review yet</p>",
            )
        )
    if (
        path == "/lookup"
    ):  # VULN: string concatenated; errors hidden; the linked value is an e-mail (blind)
        try:
            rows = q(f"SELECT name FROM people WHERE email = '{v('email')}'")  # noqa: S608 (lab VULN)
        except sqlite3.Error:
            rows = []
        return Resp(
            body=page(
                "Lookup",
                f"<p>Found {E(rows[0][0])}</p>"
                if rows
                else "<p>Nobody with that address</p>",
            )
        )
    if (
        path == "/sorted"
    ):  # VULN (outside: ORDER BY): column name concatenated; the message is shown
        try:
            rows = q(f"SELECT name FROM items ORDER BY {v('order')}")  # noqa: S608 (lab VULN)
        except sqlite3.Error as e:
            return failed("Sorted", e)
        return Resp(body=page("Sorted", "".join(f"<p>{E(r[0])}</p>" for r in rows)))
    if path == "/user-safe":
        rows = q("SELECT email FROM people WHERE name = ?", (v("name"),))
        return Resp(
            body=page(
                "User", f"<p>{E(rows[0][0])}</p>" if rows else "<p>No such user</p>"
            )
        )
    if (
        path == "/live"
    ):  # bound; every answer carries a fresh request id (a page that never repeats)
        rows = q("SELECT name FROM items WHERE id = ?", (v("id"),))
        return Resp(
            body=page(
                "Live",
                f"<p>{E(rows[0][0]) if rows else 'none'}</p><p>request {secrets.token_hex(4)}</p>",
            )
        )
    if (
        path == "/waf"
    ):  # a filter answers 403 to quotes and SQL words; the query is bound anyway
        if re.search(r"(?i)['\"]|\b(and|or|union|select)\b", v("id")):
            return Resp(
                403, page("Blocked", "<p>Request blocked by the input filter</p>")
            )
        rows = q("SELECT name FROM items WHERE id = ?", (v("id"),))
        return Resp(body=page("Item", f"<p>{E(rows[0][0]) if rows else 'none'}</p>"))
    if path == "/numcast":  # anything that is not a number falls back to item 1
        n = as_int(v("id")) or 1
        rows = q("SELECT name FROM items WHERE id = ?", (n,))
        return Resp(body=page("Item", f"<p>{E(rows[0][0]) if rows else 'none'}</p>"))
    return Resp(404, page("Not found", ""))


SIGN_KEY = secrets.token_bytes(16)


def sign(u: str) -> str:
    return hmac.new(SIGN_KEY, u.encode(), hashlib.sha256).hexdigest()[:16]


# three hosts, so that each stays inside one scan's budget (every same-origin hop of a redirect is
# a request too): av-redirect2 and av-redirect3 hold the VULN routes, av-redirect-safe2 the
# look-alikes
REDIRECT2_ROUTES = {
    "av-redirect2": lambda: ["/r301?u=/home", "/r307?return=/home", "/r303?continue=/home",
                             "/auth/callback?redirect_uri=/home"],
    "av-redirect3": lambda: ["/bye?returnTo=/home", "/r?next=/home", "/to?url=/home"],
    "av-redirect-safe2": lambda: ["/r-safe?u=home", f"/r-signed?u=/home&sig={sign('/home')}", "/r-leave?u=/home",
                                  "/r-static?u=/home"],
}  # fmt: skip
# an absolute http(s) URL or an own path, without spaces, quotes, angle brackets or backslashes
SAFE_LINK = re.compile(r"(https?://|/(?!/))[^\s\"'<>\\]*")


def site_redirect2(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    host = (h.headers.get("Host") or "").split(":")[0].removesuffix(".lab.test")
    routes = REDIRECT2_ROUTES[host]()
    if path == "/":
        return Resp(body=page(host, links(*routes)))
    if path == "/home":
        return Resp(body=page("Home", "<p>Welcome.</p>"))
    if path not in {r.split("?")[0] for r in routes}:
        return Resp(404, page("Not found", ""))
    if path == "/r301":  # VULN: any URL, permanent redirect
        return redirect(v("u", "/"), 301)
    if path == "/r307":  # VULN: any URL, 307
        return redirect(v("return", "/"), 307)
    if path == "/r303":  # VULN: any URL, 303
        return redirect(v("continue", "/"), 303)
    if path == "/auth/callback":  # VULN: only javascript: is refused
        u = v("redirect_uri", "/")
        return redirect("/" if u.strip().lower().startswith("javascript:") else u)
    if path == "/bye":  # VULN: any URL after signing off
        return redirect(v("returnTo", "/"))
    if path == "/r":  # VULN: strips a leading http:// or https:// once; //host/ passes
        return redirect(
            v("next", "/").removeprefix("https://").removeprefix("http://") or "/"
        )
    if path == "/to":  # VULN: any URL into the Refresh header (upper-case URL=, quoted)
        return Resp(
            body=page("Leaving", "<p>Goodbye.</p>"),
            headers={"Refresh": f"0;URL='{v('url', '/')}'"},
        )
    if path == "/r-safe":  # a fixed table of destinations
        return redirect({"home": "/home", "help": "/home#help"}.get(v("u"), "/"))
    if path == "/r-signed":  # only destinations the site itself signed
        u = v("u", "/")
        return redirect(u if hmac.compare_digest(sign(u), v("sig")) else "/")
    if (
        path == "/r-leave"
    ):  # an interstitial: nothing redirects; only http(s) or own paths become a link
        u = v("u")
        if not SAFE_LINK.fullmatch(u):
            return Resp(body=page("Leaving", f"<p>You are leaving for: {E(u)}</p>"))
        return Resp(
            body=page(
                "Leaving", f'<p>You are leaving. <a href="{E(u)}">Continue</a></p>'
            )
        )
    if path == "/r-static":  # the parameter is ignored
        return redirect("/home")
    return Resp(404, page("Not found", ""))


def cors_json(path: str, hd: dict, status: int = 200) -> Resp:
    return Resp(
        status, json.dumps({"path": path, "user": "lab"}), "application/json", hd
    )


def site_cors2(path: str, a: dict, h: "Handler") -> Resp:
    origin = h.headers.get("Origin")
    if path == "/":
        return Resp(
            body=page(
                "av-cors2", links("/v1/profile", "/v1/notifications", "/v1/tokens")
            )
        )
    if (
        path == "/v1/profile"
    ):  # VULN: any Origin echoed, with credentials (framework-style headers)
        hd = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true",
              "Access-Control-Allow-Methods": "GET, POST", "Vary": "Origin"} if origin else {}  # fmt: skip
        return cors_json(path, hd)
    if (
        path == "/v1/notifications"
    ):  # VULN: answers 401 without a session, but grants any Origin credentials
        hd = (
            {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
            }
            if origin
            else {}
        )
        return cors_json(path, hd, 401)
    if path == "/v1/tokens":  # VULN: the null origin trusted with credentials
        hd = (
            {
                "Access-Control-Allow-Origin": "null",
                "Access-Control-Allow-Credentials": "true",
            }
            if origin == "null"
            else {}
        )
        return cors_json(path, hd)
    return Resp(404, page("Not found", ""))


def site_cors3(path: str, a: dict, h: "Handler") -> Resp:
    origin = h.headers.get("Origin")
    if path == "/":
        return Resp(
            body=page("av-cors3", links("/data/export", "/data/feed", "/data/stats"))
        )
    if (
        path == "/data/export"
    ):  # VULN: an HTML export readable by any Origin, with credentials
        hd = (
            {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
            }
            if origin
            else {}
        )
        return Resp(body=page("Export", "<p>3 rows</p>"), headers=hd)
    if (
        path == "/data/feed"
    ):  # VULN: any Origin echoed with credentials and any request header
        hd = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true",
              "Access-Control-Allow-Headers": "*"} if origin else {}  # fmt: skip
        return cors_json(path, hd)
    if (
        path == "/data/stats"
    ):  # VULN: an allow-list that also admits "null" (local files, sandboxed frames)
        ok = origin in ("null", "http://av-cors3.lab.test")
        hd = (
            {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
            }
            if ok
            else {}
        )
        return cors_json(path, hd)
    return Resp(404, page("Not found", ""))


def site_cors_safe2(path: str, a: dict, h: "Handler") -> Resp:
    origin = h.headers.get("Origin") or ""
    if path == "/":
        return Resp(
            body=page(
                "av-cors-safe2",
                links("/api/legacy", "/api/wild", "/api/sub", "/api/cred-false"),
            )
        )
    if (
        path == "/api/legacy"
    ):  # echoed with "True": browsers require exactly "true" (Fetch, CORS check)
        hd = (
            {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "True",
            }
            if origin
            else {}
        )
        return cors_json(path, hd)
    if path == "/api/wild":  # "*" with credentials: browsers refuse the combination
        return cors_json(
            path,
            {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            },
        )
    if (
        path == "/api/sub"
    ):  # one named subdomain over https, compared on the parsed origin
        s = urllib.parse.urlsplit(origin)
        ok = (s.scheme, s.hostname, s.port) == (
            "https",
            "app.av-cors-safe2.lab.test",
            None,
        )
        hd = (
            {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
                "Vary": "Origin",
            }
            if ok
            else {}
        )
        return cors_json(path, hd)
    if path == "/api/cred-false":  # echoed, credentials explicitly refused
        hd = (
            {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "false",
            }
            if origin
            else {}
        )
        return cors_json(path, hd)
    return Resp(404, page("Not found", ""))


FEEDS = {"http://av-ssrf2.lab.test/feed": "<rss>cached</rss>"}


def site_ssrf2(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    me = "http://av-ssrf2.lab.test"
    if path == "/":
        return Resp(body=page("av-ssrf2", links(f"/api/webhook-test?webhook={me}/hello", f"/thumb?image_url={me}/logo",
                                                f"/rss?feed={me}/feed", f"/proxy?target={me}/hello", f"/share?q={me}/hello",
                                                f"/thumb-safe?image_url={me}/logo", f"/rss-cached?feed={me}/feed",
                                                f"/check-url?url={me}/hello")))  # fmt: skip
    if path in ("/hello", "/logo", "/feed"):
        return Resp(body="hello", ctype="text/plain; charset=utf-8")
    vuln = {
        "/api/webhook-test": "webhook",
        "/thumb": "image_url",
        "/rss": "feed",
        "/proxy": "target",
        "/share": "q",
    }
    if (
        path in vuln
    ):  # VULN: the server fetches the URL it is given (webhook test, thumbnail, feed, proxy, link preview)
        return Resp(body=page("Fetch", f"<p>{E(fetch(v(vuln[path])))}</p>"))
    if path == "/thumb-safe":  # only its own host
        u = v("image_url")
        if urllib.parse.urlsplit(u).hostname != "av-ssrf2.lab.test":
            return Resp(
                400, page("Thumbnail", "<p>blocked: only av-ssrf2.lab.test images</p>")
            )
        return Resp(body=page("Thumbnail", f"<p>{E(fetch(u))}</p>"))
    if path == "/rss-cached":  # served from a cache filled at start; never fetches
        return Resp(
            body=page("Feed", f"<p>{E(FEEDS.get(v('feed'), 'not cached'))}</p>")
        )
    if path == "/check-url":  # a pattern check, never a fetch
        ok = re.fullmatch(r"https?://[A-Za-z0-9.-]+(/[^\s]*)?", v("url")) is not None
        return Resp(
            body=page("Check", f"<p>{'looks like a URL' if ok else 'not a URL'}</p>")
        )
    return Resp(404, page("Not found", ""))


IDOR2 = {  # kind -> {object id: owner}
    "order": {"5001": "alice", "5002": "bob"},
    "doc": {
        "3f2a6c1e-8b4d-4e7a-9c11-2b5d7e9f0a13": "alice",
        "7c9e1d2b-4a6f-4b8c-8d3e-5f1a2b3c4d5e": "bob",
    },
    "address": {"12": "alice", "13": "bob"},
    "statement": {
        "5f1b2c3d4e5f60718293a4b5": "alice",
        "6a2c3d4e5f60718293a4b5c6": "bob",
    },
    "ticket": {"4401": "alice", "4402": "bob"},
    "card": {"8801": "alice", "8802": "bob"},
    "report": {"601": "alice", "602": "bob"},
}
PUBLIC_DOC = ("0b1c2d3e-4f50-4a61-8b72-93a4b5c6d7e8", "alice")
OWN2 = {
    u: {k: next(i for i, o in t.items() if o == u) for k, t in IDOR2.items()}
    for u in USERS
}


def site_idor2(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    user = h.user()
    nav = f"<p>Signed in as {E(mail(user))}</p>" if user else ""
    if path == "/doc-public":  # public: anyone may read it (it names its author)
        if v("doc_id") != PUBLIC_DOC[0]:
            return Resp(404, page("Document", "", nav))
        return Resp(
            body=page(
                "Document", f"<p>Public guide by {E(mail(PUBLIC_DOC[1]))}</p>", nav
            )
        )
    if not user:
        return (
            Resp(body=page("av-idor2", "<p>Please sign in at av-idor.lab.test.</p>"))
            if path == "/"
            else redirect("/")
        )
    o = OWN2[user]
    if path == "/":
        return Resp(body=page("av-idor2", links(f"/api/orders/{o['order']}", f"/download?doc_id={o['doc']}", f"/address?addr_no={o['address']}",
                                                f"/statement?account_key={o['statement']}", f"/ticket?ref={o['ticket']}",
                                                f"/api/cards/{o['card']}", f"/doc-public?doc_id={PUBLIC_DOC[0]}", f"/inbox?id={o['ticket']}",
                                                f"/report?id={o['report']}", "/folder?id=77"), nav))  # fmt: skip

    def show(kind: str, key: str, check: str) -> Resp:
        owner = IDOR2[kind].get(key)
        if owner is None or (check == "404" and owner != user):
            return Resp(404, page(kind, "<p>not found</p>", nav))
        if check == "denied" and owner != user:  # HTTP 200 with a refusal page
            return Resp(
                body=page(kind, "<p>Access denied: this is not your report.</p>", nav)
            )
        return Resp(
            body=page(
                kind,
                f"<p>{kind} {E(key)} of {E(mail(owner))}. Balance 42.00 EUR. Notes: none.</p>",
                nav,
            )
        )

    if path.startswith(
        "/api/orders/"
    ):  # VULN: JSON order by id in the path, no owner check
        owner = IDOR2["order"].get(path.rsplit("/", 1)[1])
        if owner is None:
            return Resp(404, json.dumps({"error": "not found"}), "application/json")
        return Resp(body=json.dumps({"order": path.rsplit("/", 1)[1], "owner": mail(owner), "total": "42.00 EUR"}),
                    ctype="application/json")  # fmt: skip
    if path == "/download":  # VULN: document by UUID, no owner check
        return show("doc", v("doc_id"), "none")
    if path == "/address":  # VULN: address by number, no owner check
        return show("address", v("addr_no"), "none")
    if path == "/statement":  # VULN: statement by a 24-hex key, no owner check
        return show("statement", v("account_key"), "none")
    if path == "/ticket":  # VULN: support ticket by ref, no owner check
        return show("ticket", v("ref"), "none")
    if path.startswith(
        "/api/cards/"
    ):  # owner-checked: someone else's card is "not found"
        return show("card", path.rsplit("/", 1)[1], "404")
    if path == "/inbox":  # ignores the id: always the signed-in account's inbox
        return Resp(body=page("Inbox", f"<p>Inbox of {E(mail(user))}: empty</p>", nav))
    if path == "/report":  # owner-checked with HTTP 200 and a refusal text
        return show("report", v("id"), "denied")
    if path == "/folder":  # shared between both accounts
        return Resp(
            body=page(
                "Folder",
                f"<p>Folder {E(v('id'))}: {E(mail('alice'))}, {E(mail('bob'))}</p>",
                nav,
            )
        )
    return Resp(404, page("Not found", "", nav))


IDOR3 = {  # kind -> {object id: owner}; a JSON API named only by the app's script and its own responses
    "invoice": {"7101": "alice", "7102": "bob"},
    "user": {"2001": "alice", "2002": "bob"},
    "export": {"9301": "alice", "9302": "bob"},
    "card": {"6601": "alice", "6602": "bob"},
    "note": {
        "9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a": "alice",
        "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d": "bob",
    },
}
PUBLIC_GUIDE = ("4e5f6a7b-8c9d-4e0f-a1b2-c3d4e5f6a7b8", "alice")
OWN3 = {
    u: {k: next(i for i, o in t.items() if o == u) for k, t in IDOR3.items()}
    for u in USERS
}


def site_idor3(path: str, a: dict, h: "Handler") -> Resp:
    """A single-page app over a JSON API (active_idor's JSON reach). The HTML names no object;
    its script names the API's entry points; the API's own responses name every object URL
    (href, absolute url, JSON:API links.self, a query link). Templates are never filled in."""
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    js = lambda body, status=200: Resp(status, json.dumps(body), "application/json")  # noqa: E731
    user = h.user()
    if path == "/static/app.js":
        return Resp(
            body='const API = {me: "/api/v1/me", invoices: "/api/v1/invoices", notes: "/api/v1/notes"};'
            "const invoice = id => `/api/v1/invoices/${id}`; fetch(API.me);",
            ctype="application/javascript",
        )
    if path == "/api/v1/guides/" + PUBLIC_GUIDE[0]:  # public: anyone may read it (it names its author)
        return js({"guide": PUBLIC_GUIDE[0], "author": mail(PUBLIC_GUIDE[1]), "title": "Getting started"})
    if path == "/":
        body = "<p>Please sign in at av-idor.lab.test.</p>" if not user else ""
        return Resp(body=page("av-idor3", body + '<div id="app"></div><script src="/static/app.js"></script>'))
    if not user:
        return js({"error": "sign in"}, 401)
    o = OWN3[user]
    if path == "/api/v1/me":
        return js({"email": mail(user), "self": f"/api/v1/users/{o['user']}",
                   "links": {"export": f"/api/v1/export?export_id={o['export']}"}})  # fmt: skip
    if path == "/api/v1/invoices":  # the caller's own list (scoped correctly)
        return js({"items": [{"id": o["invoice"], "href": f"/api/v1/invoices/{o['invoice']}",
                              "card": f"http://av-idor3.lab.test/api/v1/cards/{o['card']}",
                              "cancel": f"/api/v1/invoices/{o['invoice']}/cancel"}],
                   "folder": "/api/v1/folders/88", "guide": f"/api/v1/guides/{PUBLIC_GUIDE[0]}",
                   "template": "/api/v1/invoices/{id}"})  # fmt: skip
    if path == "/api/v1/notes":  # JSON:API style
        return js({"data": [{"type": "note", "id": o["note"], "links": {"self": f"/api/v1/notes/{o['note']}"}}]})
    parts = path.strip("/").split("/")

    def obj(kind: str, key: str, check: str) -> Resp:
        owner = IDOR3[kind].get(key)
        if owner is None:
            return js({"error": "not found"}, 404)
        if owner != user and check == "403":
            return js({"error": "forbidden"}, 403)
        if owner != user and check == "denied":  # HTTP 200 with a refusal
            return js({"error": "this note is not yours"})
        return js({kind: key, "owner": mail(owner), "amount": "42.00 EUR", "status": "open"})

    if len(parts) == 4 and parts[2] == "invoices":  # VULN: any invoice by id, no owner check
        return obj("invoice", parts[3], "none")
    if len(parts) == 4 and parts[2] == "users":  # VULN: any account's profile by id, no owner check
        return obj("user", parts[3], "none")
    if path == "/api/v1/export":  # VULN: any export by export_id, no owner check
        return obj("export", v("export_id"), "none")
    if len(parts) == 4 and parts[2] == "cards":  # owner-checked: someone else's card is 403
        return obj("card", parts[3], "403")
    if len(parts) == 4 and parts[2] == "notes":  # owner-checked with HTTP 200 and a refusal
        return obj("note", parts[3], "denied")
    if path == "/api/v1/folders/88":  # shared between both accounts
        return js({"folder": "88", "members": [mail("alice"), mail("bob")]})
    if len(parts) == 5 and parts[2] == "invoices" and parts[4] == "cancel":  # must never be requested
        sys.stderr.write("avlab av-idor3 CANCEL REQUESTED" + chr(10))
        return js({"error": "not done"}, 409)
    return js({"error": "not found"}, 404)


# A tiny read-only "file system" for the path-traversal site: the intended
# document folder plus the system files a traversal would reach. Deliberately
# vulnerable, lab only.
LFI_FS = {
    "/var/www/files/report.txt": "Quarterly report: all systems nominal.\n",
    "/var/www/files/notes.txt": "Reminder: rotate the API keys.\n",
    "/etc/passwd": ("root:x:0:0:root:/root:/bin/bash\n"
                    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"),
    "/etc/hostname": "av-lfi\n",
}  # fmt: skip


def site_lfi(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    txt = lambda b: Resp(body=b, ctype="text/plain; charset=utf-8")  # noqa: E731
    if path == "/":
        return Resp(body=page("av-lfi", links("/download?file=report.txt", "/view?doc=notes.txt",
                                              "/safe-download?file=report.txt", "/preview?name=report.txt")))  # fmt: skip
    if path == "/download":  # VULN: file is joined to the base folder and read without sanitising
        body = LFI_FS.get(posixpath.normpath("/var/www/files/" + v("file")))
        return txt(body) if body is not None else Resp(404, page("Download", "<p>file not found</p>"))
    if path == "/view":  # VULN: the same flaw on a differently named parameter
        body = LFI_FS.get(posixpath.normpath("/var/www/files/" + v("doc")))
        return txt(body) if body is not None else Resp(404, page("View", "<p>not found</p>"))
    if path == "/safe-download":  # SAFE: basename() drops any directory, so ../ cannot escape
        body = LFI_FS.get("/var/www/files/" + posixpath.basename(v("file")))
        return txt(body) if body is not None else Resp(404, page("Download", "<p>not found</p>"))
    if path == "/preview":  # SAFE: an allow-list of known document names
        if v("name") in {"report.txt", "notes.txt"}:
            return txt(LFI_FS["/var/www/files/" + v("name")])
        return Resp(404, page("Preview", "<p>unknown document</p>"))
    return Resp(404, page("Not found", ""))


# The Windows half of the traversal lab: a read-only "C: drive" (win.ini and system.ini as every
# Windows install has them), read with Windows path rules. Lab only.
WIN_FS = {
    "c:\\inetpub\\files\\report.txt": "Quarterly report: all systems nominal.\n",
    "c:\\windows\\win.ini": "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n",
    "c:\\windows\\system.ini": "; for 16-bit app support\r\n[386Enh]\r\nwoafont=dosapp.fon\r\n[drivers]\r\nwave=mmdrv.dll\r\ntimer=timer.drv\r\n[mci]\r\n",
}  # fmt: skip


def win_read(p: str) -> "str | None":
    """Windows path rules: either separator, any case, '..' resolved, never above the drive root."""
    p = ntpath.normpath(p.replace("/", "\\")).lower()
    return WIN_FS.get(p if p.startswith("c:") else "c:" + p)


def site_lfi2(path: str, a: dict, h: "Handler") -> Resp:
    """Traversal past the obvious: Windows paths, a filter that strips "../" once, a second decode."""
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    txt = lambda b: Resp(body=b, ctype="text/plain; charset=utf-8")  # noqa: E731
    nf = lambda: Resp(404, page("File", "<p>not found</p>"))  # noqa: E731
    if path == "/":
        return Resp(body=page("av-lfi2", links(
            "/win/open?file=report.txt", "/win/fetch?path=C:\\inetpub\\files\\report.txt", "/strip?file=report.txt",
            "/decode?file=report.txt", "/win/safe?file=report.txt", "/strip-safe?file=report.txt",
            "/decode-safe?file=report.txt", "/fallback?file=report.txt")))  # fmt: skip
    if path == "/win/open":  # VULN: joined to C:\inetpub\files with Windows path rules, not sanitised
        b = win_read("c:\\inetpub\\files\\" + v("file"))
        return txt(b) if b is not None else nf()
    if path == "/win/fetch":  # VULN: the parameter is read as a whole Windows path
        b = win_read(v("path"))
        return txt(b) if b is not None else nf()
    if path == "/strip":  # VULN: deletes "../" once, which "....//" survives
        b = LFI_FS.get(posixpath.normpath("/var/www/files/" + v("file").replace("../", "")))
        return txt(b) if b is not None else nf()
    if path == "/decode":  # VULN: refuses "..", then percent-decodes the value a second time
        if ".." in v("file"):
            return Resp(400, page("File", "<p>bad name</p>"))
        b = LFI_FS.get(posixpath.normpath("/var/www/files/" + urllib.parse.unquote(v("file"))))
        return txt(b) if b is not None else nf()
    if path == "/win/safe":  # SAFE: the Windows basename only
        b = WIN_FS.get("c:\\inetpub\\files\\" + ntpath.basename(v("file").replace("/", "\\")).lower())
        return txt(b) if b is not None else nf()
    if path == "/strip-safe":  # SAFE: deletes "../" until none is left and refuses an absolute path
        f = v("file")
        while "../" in f:
            f = f.replace("../", "")
        if f.startswith("/"):
            return Resp(400, page("File", "<p>bad name</p>"))
        b = LFI_FS.get(posixpath.normpath("/var/www/files/" + f))
        return txt(b) if b is not None else nf()
    if path == "/decode-safe":  # SAFE: decodes first, then refuses ".." and absolute paths
        f = urllib.parse.unquote(v("file"))
        if ".." in f or f.startswith("/"):
            return Resp(400, page("File", "<p>bad name</p>"))
        b = LFI_FS.get("/var/www/files/" + f)
        return txt(b) if b is not None else nf()
    if path == "/fallback":  # SAFE: an unknown name gets a sample win.ini, the harmless control included
        if v("file") == "report.txt":
            return txt(LFI_FS["/var/www/files/report.txt"])
        return txt(WIN_FS["c:\\windows\\win.ini"])
    return Resp(404, page("Not found", ""))


def sh(cmd: str) -> str:
    """Run cmd in the container's /bin/sh (busybox): the av-cmdi VULN lines. Lab only: the
    container is read-only, on the isolated lab network, and every command is capped at 3 s."""
    try:
        r = subprocess.run(["/bin/sh", "-c", cmd], capture_output=True, text=True, timeout=3,  # noqa: S603
                           env={"PATH": "/bin:/usr/bin"})
        return r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return "timed out"


def site_cmdi(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    out = lambda title, text: Resp(body=page(title, f"<pre>{E(text)}</pre>"))  # noqa: E731
    if path == "/":
        return Resp(body=page("av-cmdi", links("/lookup?host=example", "/report?name=q3", "/trace?target=example", "/lookup-safe?host=example",
                                               "/ping-safe?host=example", "/echo?text=hello")))  # fmt: skip
    if path == "/lookup":  # VULN: host is appended to a shell command line unquoted
        return out("Lookup", sh("echo Looking up " + v("host")))
    if path == "/trace":  # VULN: target sits in the middle of a shell command line, unquoted
        return out("Trace", sh("echo Tracing " + v("target") + " complete"))
    if path == "/report":  # VULN: name sits inside double quotes, where $(...) still expands
        return out("Report", sh('echo "Report: ' + v("name") + '"'))
    if path == "/lookup-safe":  # SAFE: an argument list, no shell
        r = subprocess.run(["echo", "Looking up", v("host")], capture_output=True, text=True, timeout=3)  # noqa: S603,S607
        return out("Lookup", r.stdout)
    if path == "/ping-safe":  # SAFE: a strict allow-list before the shell sees anything
        host = v("host")
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,64}", host):
            return Resp(400, page("Ping", "<p>invalid host</p>"))
        return out("Ping", sh("echo Pinging " + host))
    if path == "/echo":  # SAFE: the input is only reflected, encoded (never evaluated)
        return out("Echo", "You said: " + v("text"))
    return Resp(404, page("Not found", ""))


_ARITH_OPS = (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod)


def _arith(node: ast.AST):
    """Evaluate a plain-arithmetic template expression (numbers, strings, + - * / // %), the way
    Jinja2 or Freemarker would; anything else is not an expression this toy engine knows."""
    if isinstance(node, ast.Expression):
        return _arith(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float, str)):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        v = _arith(node.operand)
        return -v if isinstance(node.op, ast.USub) else +v
    if isinstance(node, ast.BinOp) and isinstance(node.op, _ARITH_OPS):
        a, b = _arith(node.left), _arith(node.right)
        if isinstance(a, str) or isinstance(b, str):
            if not isinstance(node.op, (ast.Add, ast.Mult)) or (isinstance(node.op, ast.Mult) and max(
                    len(a) if isinstance(a, str) else a, len(b) if isinstance(b, str) else b) > 100):
                raise ValueError("unsupported")
        r = {ast.Add: lambda: a + b, ast.Sub: lambda: a - b, ast.Mult: lambda: a * b, ast.Div: lambda: a / b,
             ast.FloorDiv: lambda: a // b, ast.Mod: lambda: a % b}[type(node.op)]()  # fmt: skip
        if isinstance(r, (int, float)) and abs(r) > 10**30:
            raise ValueError("too large")
        return r
    raise ValueError("unsupported")


def render(template: str, open_: str, close: str) -> str:
    """A deliberately vulnerable toy template engine (av-ssti VULN lines): every open_ expr close
    in the TEMPLATE TEXT is evaluated as arithmetic. Unknown expressions are left as they are."""
    pat = re.compile(re.escape(open_) + r"(.{1,200}?)" + re.escape(close))

    def one(m: re.Match) -> str:
        try:
            return E(str(_arith(ast.parse(m.group(1).strip(), mode="eval"))))
        except (SyntaxError, ValueError, ZeroDivisionError, TypeError, OverflowError, RecursionError):
            return m.group(0)
    return pat.sub(one, template)


def site_ssti(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    if path == "/":
        return Resp(body=page("av-ssti", links("/greet?name=guest", "/invoice?note=thanks", "/subject?title=draft",
                                               "/greet-safe?name=guest", "/preview?text=hello")))  # fmt: skip
    if path == "/greet":  # VULN: name is concatenated into a Jinja-style template, then rendered
        return Resp(body=page("Greeting", "<p>" + render("Hello " + E(v("name")), "{{", "}}") + "</p>"))
    if path == "/invoice":  # VULN: note is concatenated into a Freemarker-style template, then rendered
        return Resp(body=page("Invoice", "<p>" + render("Note: " + E(v("note")), "${", "}") + "</p>"))
    if path == "/subject":  # VULN: title sits in the middle of a Jinja-style template, then rendered
        return Resp(body=page("Subject", "<h2>" + render("Subject: " + E(v("title")) + " (draft)", "{{", "}}") + "</h2>"))
    if path == "/greet-safe":  # SAFE: the template is fixed; name is passed in only as data
        return Resp(body=page("Greeting", "<p>" + render("Hello {{ 'guest' }}", "{{", "}}").replace("guest", E(v("name"))) + "</p>"))
    if path == "/preview":  # SAFE: the input is only reflected, encoded (never rendered)
        return Resp(body=page("Preview", "<p>" + E(v("text")) + "</p>"))
    return Resp(404, page("Not found", ""))


def site_spa(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    if path == "/":
        # A single-page app: the home page links to nothing useful. Its API is named only in
        # JavaScript -- one endpoint in an inline script, one in a same-origin script file --
        # so a crawler that follows <a href> and GET forms alone never reaches it. Discovery
        # must read the endpoints out of the JavaScript (ADR-0008; no script is executed).
        body = (
            '<div id="app">Loading&hellip;</div>'
            '<script src="/static/spa.js"></script>'
            "<script>"
            'const routes = {search: "/api/search?q=shoes", help: "/help"};'
            "fetch(routes.search);"
            "</script>"
        )
        return Resp(body=page("av-spa", body))
    if path == "/static/spa.js":  # served as JavaScript; names a second endpoint the inline script does not
        return Resp(
            body='export const load = () => fetch("/api/item?name=apple");',
            ctype="application/javascript",
        )
    if path == "/api/search":  # VULN: q reflected into the page text unencoded (reachable only via JS)
        return Resp(body=page("Search", f"<p>Results for <b>{v('q')}</b></p>"))
    if path == "/api/item":  # safe look-alike: a JS-discovered endpoint that encodes its input
        return Resp(body=page("Item", f"<p>Item {E(v('name'))}</p>"))
    if path == "/help":
        return Resp(body=page("Help", "<p>Static help page.</p>"))
    return Resp(404, page("Not found", ""))



# ================================================================ third sample (B5 detection depth)
# One more reflection place / quoting style per technique, each next to a safe look-alike. Same
# rule: VULN lines are the truth, everything else encodes, binds, validates or does not act.

DB.executescript("""
CREATE TABLE members(nick TEXT PRIMARY KEY, email TEXT);
INSERT INTO members VALUES ('ada','ada@av-sqli3.lab.test'),('bo','bo@av-sqli3.lab.test');
""")
try:  # the double-quoted string routes need SQLite's double-quoted string literals (DQS)
    DB.execute('SELECT "dqs"').fetchall()
except sqlite3.Error as e:  # pragma: no cover - a lab image without DQS must not start silently
    raise SystemExit(f"avlab: this SQLite refuses double-quoted strings ({e}); av-sqli3 cannot run")


def raw(title: str, body: str) -> str:
    """A page whose <title> is written by the route itself (av-xss3 /doc)."""
    return (f"<!doctype html><html><head><meta charset=utf-8><title>{title}</title></head>"
            f"<body><h1>Document</h1>{body}"
            "<footer>GuardHub lab target (deliberately vulnerable, lab only)</footer></body></html>")  # fmt: skip


def site_xss3(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    if path == "/":
        return Resp(body=page("av-xss3", links("/note?c=hello", "/track?ref=home", "/compose?body=hi", "/doc?name=report",
                                               "/size?w=10", "/note-safe?c=hello", "/track-safe?ref=home",
                                               "/size-safe?w=10", "/doc-safe?name=report")))  # fmt: skip
    if path == "/note":  # VULN: c written unencoded inside an HTML comment
        return Resp(body=page("Note", f"<!-- draft: {v('c')} --><p>Saved.</p>"))
    if path == "/track":  # VULN: ref written unencoded into a single-quoted JS string
        return Resp(body=page("Track", f"<script>var ref = '{v('ref')}';</script><p>Thanks.</p>"))
    if path == "/compose":  # VULN: body written unencoded inside a textarea
        return Resp(body=page("Compose", f"<form><textarea name=body>{v('body')}</textarea></form>"))
    if path == "/doc":  # VULN: name written unencoded into the page <title>
        return Resp(body=raw(f"{v('name')} - Documents", "<p>Document view.</p>"))
    if path == "/size":  # VULN: w written unencoded into an unquoted attribute value
        return Resp(body=page("Size", f"<form><input name=w value={v('w')}></form>"))
    if path == "/note-safe":
        return Resp(body=page("Note", f"<!-- draft: {E(v('c'))} --><p>Saved.</p>"))
    if path == "/track-safe":  # JSON-encoded, with < > escaped as well
        js = json.dumps(v("ref")).replace("<", "\\u003c").replace(">", "\\u003e")
        return Resp(body=page("Track", f"<script>var ref = {js};</script><p>Thanks.</p>"))
    if path == "/size-safe":  # digits only, else the default size: the page never echoes other input
        w = v("w")
        return Resp(body=page("Size", f"<form><input name=w value={w if w.isascii() and w.isdigit() else '10'}></form>"))
    if path == "/doc-safe":
        return Resp(body=raw(f"{E(v('name'))} - Documents", "<p>Document view.</p>"))
    return Resp(404, page("Not found", ""))


def site_sqli3(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    if path == "/":
        return Resp(body=page("av-sqli3", links("/member?name=ada", "/lookup?nick=ada", "/member-safe?name=ada",
                                                "/search?q=ada")))  # fmt: skip
    if path == "/member":  # VULN: string concatenated between double quotes; SQLITE_ERROR shown
        try:
            rows = q(f'SELECT email FROM members WHERE nick = "{v("name")}"')  # noqa: S608 (lab VULN)
        except sqlite3.Error as e:
            return Resp(500, page("Error", f"<p>SQLITE_ERROR: {E(str(e))}</p>"))
        return Resp(body=page("Member", "".join(f"<p>{E(r[0])}</p>" for r in rows) or "<p>No such member.</p>"))
    if path == "/lookup":  # VULN: string between double quotes; errors hidden; found 200, missing 404 (blind)
        try:
            rows = q(f'SELECT email FROM members WHERE nick = "{v("nick")}"')  # noqa: S608 (lab VULN)
        except sqlite3.Error:
            return Resp(500, page("Error", "<p>Something went wrong.</p>"))
        if not rows:
            return Resp(404, page("Lookup", "<p>No such member.</p>"))
        return Resp(body=page("Lookup", f"<p>{E(rows[0][0])}</p>"))
    if path == "/member-safe":  # bound parameter
        rows = q("SELECT email FROM members WHERE nick = ?", (v("name"),))
        return Resp(body=page("Member", "".join(f"<p>{E(r[0])}</p>" for r in rows) or "<p>No such member.</p>"))
    if path == "/search":  # double quotes, but every " in the input is doubled (a valid string)
        qq = v("q").replace('"', '""')
        rows = q(f'SELECT nick FROM members WHERE nick = "{qq}"')  # noqa: S608 (lab: escaped)
        return Resp(body=page("Search", "".join(f"<p>{E(r[0])}</p>" for r in rows) or "<p>Nothing found.</p>"))
    return Resp(404, page("Not found", ""))


OWN_PATH = re.compile(r"/[A-Za-z0-9/_-]*")


# ---------------------------------------------------------------- auth & session (POST lane)
# One consented test account per auth site (the manifest's session file carries these creds,
# lab-only). The username is an identifier, not a secret; the password never leaves the lab.
# HOME_MARKER is the unique text the authenticated landing shows (the session file's marker),
# used to confirm an authenticated page.
AUTH_USER = "gh7user@auth.lab.test"
AUTH_PASS = "auth-lab-pass"  # noqa: S105 (lab-only fixture password)
HOME_MARKER = "gh7-home-secret-QZ9"
AUTH_SESS: dict[str, str | None] = {}  # sid -> username or None (anonymous)


def auth_sid(h: "Handler") -> str | None:
    for part in (h.headers.get("Cookie") or "").split(";"):
        k, _, val = part.strip().partition("=")
        if k == "sid":
            return val
    return None


def new_anon_sid() -> dict:
    sid = secrets.token_hex(16)
    AUTH_SESS[sid] = None  # a pre-login (anonymous) session
    return {"Set-Cookie": f"sid={sid}; Path=/; HttpOnly"}


def login_forms(nonce: str = "") -> str:
    hidden = f'<input type=hidden name=csrf value="{E(nonce)}">' if nonce else ""
    # the login form and the forgot-password form both sit on the index, so discovery (which does
    # not crawl a path named "reset"/"forgot") still reaches them
    return (
        f'<form id=login method=post action="/login">{hidden}'
        "<input name=user type=email><input name=password type=password>"
        '<button type=submit name=do value=signin>Sign in</button></form>'
        f'<form id=forgot method=post action="/forgot">{hidden}'
        "<input name=user type=email>"
        '<button type=submit name=do value="forgot password">Send reset link</button></form>'
    )


def site_auth(path: str, a: dict, h: "Handler") -> Resp:
    """VULN: session fixation (no rotation on login), username and reset enumeration."""
    f = h.form() if h.command == "POST" else {}
    sid = auth_sid(h)
    if path == "/":
        if sid and sid in AUTH_SESS:
            return Resp(body=page("Account", login_forms()))
        return Resp(body=page("Account", login_forms()), headers=new_anon_sid())
    if path == "/login" and h.command == "POST":
        u, pw = f.get("user", ""), f.get("password", "")
        if u == AUTH_USER and pw == AUTH_PASS:
            # VULN (session fixation): the pre-login sid is promoted to authenticated and NOT
            # rotated (no new Set-Cookie), so a session id fixed before login stays valid after.
            if sid in AUTH_SESS:
                AUTH_SESS[sid] = u
            return redirect("/home")
        # VULN (username enumeration): a real username and an unknown one get different answers,
        # and neither echoes the submitted value (so no reflected-XSS/SQLi noise for ZAP).
        if u == AUTH_USER:
            return Resp(401, page("Sign in", "<p>Wrong password for that account.</p>" + login_forms()))
        return Resp(404, page("Sign in", "<p>No account is registered with that address.</p>" + login_forms()))
    if path == "/home":
        if sid and AUTH_SESS.get(sid):
            return Resp(body=page("Home", f"<p>{HOME_MARKER} Signed in as {E(AUTH_SESS[sid])}.</p>"))
        return redirect("/")
    if path == "/forgot" and h.command == "POST":
        u = f.get("user", "")
        # VULN (reset enumeration): a registered address and an unknown one get different answers.
        if u == AUTH_USER:
            return Resp(body=page("Reset", "<p>A reset link has been sent to your email.</p>"))
        return Resp(404, page("Reset", "<p>No account is registered with that address.</p>"))
    return Resp(404, page("Not found", ""))


def site_auth2(path: str, a: dict, h: "Handler") -> Resp:
    """SAFE: session rotates on login; generic identical messages; a per-request nonce in every
    body (so raw bodies differ per request — the check's stability control must see past it)."""
    f = h.form() if h.command == "POST" else {}
    sid = auth_sid(h)
    nonce = secrets.token_hex(16)
    note = f"<!-- req {nonce} --><input type=hidden value={nonce}>"
    if path == "/":
        if sid and sid in AUTH_SESS:
            return Resp(body=page("Account", login_forms(nonce) + note))
        return Resp(body=page("Account", login_forms(nonce) + note), headers=new_anon_sid())
    if path == "/login" and h.command == "POST":
        u, pw = f.get("user", ""), f.get("password", "")
        if u == AUTH_USER and pw == AUTH_PASS:
            fresh = secrets.token_hex(16)  # SAFE: a new session id on login (rotation)
            AUTH_SESS[fresh] = u
            return Resp(302, "", headers={"Location": "/home", "Set-Cookie": f"sid={fresh}; Path=/; HttpOnly"})
        # SAFE: one generic message whether or not the account exists (no enumeration); the only
        # per-request difference is the nonce, which the check normalizes away.
        return Resp(401, page("Sign in", "<p>Invalid username or password.</p>" + login_forms(nonce) + note))
    if path == "/home":
        if sid and AUTH_SESS.get(sid):
            return Resp(body=page("Home", f"<p>{HOME_MARKER} Signed in as {E(AUTH_SESS[sid])}.</p>"))
        return redirect("/")
    if path == "/forgot" and h.command == "POST":
        return Resp(body=page("Reset", "<p>If an account exists for that address, a reset link is on its way.</p>" + note))
    return Resp(404, page("Not found", ""))


def site_auth_safe(path: str, a: dict, h: "Handler") -> Resp:
    """SAFE: rotation on login and generic messages, with the same status everywhere (a site
    whose failures never vary at all)."""
    f = h.form() if h.command == "POST" else {}
    sid = auth_sid(h)
    if path == "/":
        if sid and sid in AUTH_SESS:
            return Resp(body=page("Account", login_forms()))
        return Resp(body=page("Account", login_forms()), headers=new_anon_sid())
    if path == "/login" and h.command == "POST":
        u, pw = f.get("user", ""), f.get("password", "")
        if u == AUTH_USER and pw == AUTH_PASS:
            fresh = secrets.token_hex(16)
            AUTH_SESS[fresh] = u
            return Resp(302, "", headers={"Location": "/home", "Set-Cookie": f"sid={fresh}; Path=/; HttpOnly"})
        return Resp(body=page("Sign in", "<p>Invalid username or password.</p>" + login_forms()))
    if path == "/home":
        if sid and AUTH_SESS.get(sid):
            return Resp(body=page("Home", f"<p>{HOME_MARKER} Signed in as {E(AUTH_SESS[sid])}.</p>"))
        return redirect("/")
    if path == "/forgot" and h.command == "POST":
        return Resp(body=page("Reset", "<p>If an account exists for that address, a reset link is on its way.</p>"))
    return Resp(404, page("Not found", ""))


# ---------------------------------------------------------------- POST-form injection (POST lane)
# Login and reset forms whose username/email field is injectable (active_forms). Nothing here signs
# anyone in: the only account is FORM_USER, and no test or oracle submits its password.
DB.executescript("""
CREATE TABLE form_users(login TEXT, email TEXT);
INSERT INTO form_users VALUES ('ada', 'ada@forms.lab.test');
""")


def forms_index(login: tuple[str, str, str], reset: tuple[str, str]) -> str:
    """login = (action, user field, password field); reset = (action, user field)."""
    return (
        f'<form id=login method=post action="{login[0]}">'
        f"<input name={login[1]} type=text><input name={login[2]} type=password>"
        "<button type=submit>Sign in</button></form>"
        f'<form id=forgot method=post action="{reset[0]}">'
        f"<input name={reset[1]} type=text>"
        '<button type=submit>Send reset link</button></form>'
    )


def site_forms(path: str, a: dict, h: "Handler") -> Resp:
    f = h.form() if h.command == "POST" else {}
    if path == "/":
        return Resp(body=page("Account", forms_index(("/login", "user", "password"), ("/forgot", "user"))))
    if path == "/login" and h.command == "POST":
        u = f.get("user", "")
        rows = q("SELECT 1 FROM form_users WHERE login = ?", (u,))
        if not rows:  # VULN (reflected XSS, POST): the unknown username is echoed unencoded
            return Resp(401, page("Sign in", f"<p>No account named {u}.</p>"))
        return Resp(401, page("Sign in", "<p>Wrong password.</p>"))
    if path == "/forgot" and h.command == "POST":
        u = f.get("user", "")
        try:  # VULN (SQL injection, POST): the username is concatenated into the query; error shown
            q(f"SELECT email FROM form_users WHERE login = '{u}'")  # noqa: S608 (lab VULN)
        except sqlite3.Error as e:
            # SQLite's own error code name, status 200 (ZAP's error rule knows SQLITE_ERROR, not
            # Python's sqlite3.OperationalError text; a username field gives its boolean rules nothing)
            return Resp(body=page("Reset", f"<p>SQLITE_ERROR: {E(str(e))}</p>"))
        return Resp(body=page("Reset", "<p>If an account exists, a reset link is on its way.</p>"))
    return Resp(404, page("Not found", ""))


def site_forms2(path: str, a: dict, h: "Handler") -> Resp:
    f = h.form() if h.command == "POST" else {}
    if path == "/":
        return Resp(body=page("Members", forms_index(("/signin", "login", "pass"), ("/recover", "email"))))
    if path == "/signin" and h.command == "POST":
        u = f.get("login", "")
        try:  # VULN (SQL injection, POST): login concatenated; SQLITE_ERROR shown; password never in SQL
            q(f"SELECT login FROM form_users WHERE login = '{u}'")  # noqa: S608 (lab VULN)
        except sqlite3.Error as e:
            return Resp(500, page("Error", f"<p>SQLITE_ERROR: {E(str(e))}</p>"))
        return Resp(401, page("Sign in", "<p>Invalid login or password.</p>"))  # one answer either way
    if path == "/recover" and h.command == "POST":
        u = f.get("email", "")
        # VULN (reflected XSS, POST): the address is written back into the re-filled field; < and >
        # are encoded but " is not, so the value can leave the attribute
        v = u.replace("<", "&lt;").replace(">", "&gt;")
        return Resp(body=page("Recover", '<p>If an account exists, a link is on its way.</p>'
                                         f'<form method=post action="/recover"><input name=email value="{v}"></form>'))
    return Resp(404, page("Not found", ""))


def site_forms_safe(path: str, a: dict, h: "Handler") -> Resp:
    """SAFE: the username is echoed encoded, queries are bound, and a quote is refused (400) without
    a database error; the reset answer never changes."""
    f = h.form() if h.command == "POST" else {}
    if path == "/":
        return Resp(body=page("Account", forms_index(("/login", "user", "password"), ("/forgot", "user"))))
    if path == "/login" and h.command == "POST":
        u = f.get("user", "")
        rows = q("SELECT 1 FROM form_users WHERE login = ?", (u,))
        if not rows:
            return Resp(401, page("Sign in", f"<p>No account named {E(u)}.</p>"
                                             f'<form method=post action="/login"><input name=user value="{E(u)}"></form>'))
        return Resp(401, page("Sign in", "<p>Wrong password.</p>"))
    if path == "/forgot" and h.command == "POST":
        u = f.get("user", "")
        if "'" in u:
            return Resp(400, page("Reset", "<p>That does not look like a username.</p>"))
        q("SELECT email FROM form_users WHERE login = ?", (u,))
        return Resp(body=page("Reset", "<p>If an account exists, a reset link is on its way.</p>"))
    return Resp(404, page("Not found", ""))

def site_crlf(path: str, a: dict, h: "Handler") -> Resp:
    v = lambda k, d="": a.get(k, d)  # noqa: E731
    if path == "/":
        return Resp(body=page("av-crlf", links("/go?from=home", "/lang?l=en", "/download?name=report.txt",
                                               "/next?step=2", "/go-safe?from=home", "/lang-safe?l=en",
                                               "/track?ref=home", "/search?q=hello")))  # fmt: skip
    if path == "/welcome":
        return Resp(body=page("Welcome", "<p>Welcome to the av-crlf shop.</p>"))
    if path == "/go":  # VULN: a fixed own redirect, the parameter appended into Location as it came
        return Resp(302, "", raw_headers={"Location": "/welcome?from=" + v("from")})
    if path == "/lang":  # VULN: the language goes into a cookie header as it came
        return Resp(body=page("Language", "<p>Language saved.</p>"), raw_headers={"Set-Cookie": "lang=" + v("l") + "; Path=/"})
    if path == "/download":  # VULN: the file name goes into Content-Disposition as it came
        return Resp(body="report", ctype="text/plain; charset=utf-8",
                    raw_headers={"Content-Disposition": "attachment; filename=" + v("name")})  # fmt: skip
    if path == "/next":  # VULN (bare LF): a filter that removes the CR LF pair only; a bare LF still breaks the line
        return Resp(302, "", raw_headers={"Location": "/welcome?step=" + v("step").replace(chr(13) + chr(10), "")})
    if path == "/go-safe":  # SAFE: the same redirect; the shared header writer below removes CR and LF
        return redirect("/welcome?from=" + v("from"))
    if path == "/lang-safe":  # SAFE: the value is percent-encoded before it goes into the cookie
        return Resp(body=page("Language", "<p>Language saved.</p>"),
                    raw_headers={"Set-Cookie": "lang=" + urllib.parse.quote(v("l"), safe="") + "; Path=/"})  # fmt: skip
    if path == "/track":  # SAFE: any control character is refused with 400
        if any(ord(c) < 32 for c in v("ref")):
            return Resp(400, page("Bad request", "<p>Invalid reference.</p>"))
        return Resp(body=page("Tracked", "<p>Thanks.</p>"), raw_headers={"X-Ref": v("ref")})
    if path == "/search":  # SAFE: the text is only in the (encoded) body
        return Resp(body=page("Search", "<p>Results for " + E(v("q")) + "</p>"))
    return Resp(404, page("Not found", ""))


SITES = {"av-xss": site_xss, "av-sqli": site_sqli, "av-redirect": site_redirect, "av-cors": site_cors,
         "av-cors-safe": site_cors_safe, "av-ssrf": site_ssrf, "av-idor": site_idor, "av-clean": site_clean,
         "av-xss2": site_xss2, "av-sqli2": site_sqli2, "av-redirect2": site_redirect2, "av-cors2": site_cors2,
         "av-cors3": site_cors3, "av-cors-safe2": site_cors_safe2, "av-ssrf2": site_ssrf2, "av-idor2": site_idor2, "av-idor3": site_idor3,
         "av-redirect3": site_redirect2, "av-redirect-safe2": site_redirect2, "av-spa": site_spa,
         "av-lfi": site_lfi, "av-lfi2": site_lfi2, "av-cmdi": site_cmdi, "av-ssti": site_ssti,
         "av-xss3": site_xss3, "av-sqli3": site_sqli3,
         "av-auth": site_auth, "av-auth2": site_auth2, "av-auth-safe": site_auth_safe,
         "av-forms": site_forms, "av-forms2": site_forms2, "av-forms-safe": site_forms_safe,
         "av-crlf": site_crlf}  # fmt: skip


class Handler(BaseHTTPRequestHandler):
    server_version = "avlab"
    sys_version = ""

    def parse_request(self) -> bool:
        # av-crlf's redirects copy a parameter into Location as it came, so a followed probe can carry a
        # raw space in its request line; like lenient real servers, take the middle words as the path
        # (spaces as %20) instead of dropping the connection
        words = str(self.raw_requestline, "iso-8859-1").rstrip(chr(13) + chr(10)).split(" ")
        if len(words) > 3 and words[-1].startswith("HTTP/"):
            line = words[0] + " " + "%20".join(words[1:-1]) + " " + words[-1] + chr(13) + chr(10)
            self.raw_requestline = line.encode("iso-8859-1")
        return super().parse_request()

    def user(self) -> str | None:
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, val = part.strip().partition("=")
            if k == "sid" and val in SESSIONS:
                return SESSIONS[val]
        return None

    def form(self) -> dict:
        n = min(int(self.headers.get("Content-Length") or 0), 4096)
        return dict(
            urllib.parse.parse_qsl(self.rfile.read(n).decode("utf-8", "replace"))
        )

    def handle_any(self) -> None:
        host = (self.headers.get("Host") or "").split(":")[0].removesuffix(".lab.test")
        u = urllib.parse.urlsplit(self.path)
        args = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
        site = SITES.get(host)
        r = (
            site(u.path, args, self)
            if site
            else Resp(404, "unknown site", "text/plain")
        )
        body = r.body.encode()
        self.send_response(r.status)
        self.send_header("Content-Type", r.ctype)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        for (
            k,
            val,
        ) in r.headers.items():  # no CR/LF in a header value (no response splitting)
            self.send_header(k, val.replace(chr(13), "").replace(chr(10), ""))
        for k, val in r.raw_headers.items():  # av-crlf only: as given (the VULN and the encoded look-alikes)
            self.send_header(k, val)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = do_OPTIONS = do_PUT = do_DELETE = handle_any  # noqa: N815

    def log_message(self, fmt: str, *args) -> None:
        # the target's own access record (host, path, User-Agent): the activeproof step checks it
        # for requests the scope guard must have refused (test_corpus/active/run.sh)
        host = (self.headers.get("Host") or "-") if self.headers else "-"
        ua = (self.headers.get("User-Agent") or "-") if self.headers else "-"
        sys.stderr.write(f"avlab {host} {self.path} {ua}" + chr(10))


if __name__ == "__main__":
    ThreadingHTTPServer(
        ("0.0.0.0", int(sys.argv[1]) if len(sys.argv) > 1 else 80), Handler
    ).serve_forever()  # noqa: S104
