"""Second IDOR / BOLA oracle for active_idor (Gate M): ZAP's Access Control add-on.

    python3 oracle_zap_acl.py ORIGIN SESSIONS_JSON OBJECTS_TSV [ZAP_API] [UPSTREAM_PROXY] > zap-acl-<name>.json

ZAP's own access-control test, not the scanner's method and not oracle_idor.py's marker rules: ZAP
requests every object URL of account A from the lab's design data (objects.tsv, this ORIGIN's rows)
once as A (through a Cookie replacer rule, which fills ZAP's sites tree) and the home page once
as B (ZAP learns B's HTTP session from it), then the Access Control add-on replays each object
request as user B (that session) and
compares the answer with the rule "B is DENIED this URL". An answer ZAP's authorization detection
does not read as a refusal (status 301/302/303/307/401/403/404 or a refusal text, OR) is alert
10102 "Access Control Issue - Improper Authorization".

Every listed URL is DENIED for B, also A's public, shared or not-A objects: the rules carry no lab
labels, so ZAP alone decides. A public or shared object that B may read is then a ZAP alert where
the ground truth says safe: ORACLE NOISE (zap_fp in compare.py), never a failure. GET only: the
add-on replays the GETs ZAP sent; nothing else is requested.

Prints {origin: {"alerts": [...], "notes": [...]}} as JSON on stdout, the shape of oracle_zap.py.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from urllib.parse import parse_qsl, urlsplit

ACL_RULE = 10102  # Access Control Issue - Improper Authorization
REFUSED_STATUS_LINE = r"^HTTP/1\.[01] (30[1237]|40[134])"
REFUSED_BODY = r"(?i)(not yours|access denied|forbidden|not found|not allowed|unauthori[sz]ed|permission denied)"
CTX = "acl"


def main() -> int:
    origin = sys.argv[1].rstrip("/")
    sess = json.load(open(sys.argv[2], encoding="utf-8"))
    api_base = (sys.argv[4] if len(sys.argv) > 4 else "http://127.0.0.1:8090").rstrip("/")
    upstream = sys.argv[5] if len(sys.argv) > 5 else ""
    host = urlsplit(origin).netloc
    target = host.split(".")[0]

    def api(path: str, **params: str) -> dict:
        url = f"{api_base}/JSON/{path}/?" + urllib.parse.urlencode(params)
        try:
            with urllib.request.urlopen(url, timeout=120) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            raise SystemExit(f"ZAP {path}: {e.read().decode('utf-8', 'replace')[:300]}")

    urls = []
    for line in open(sys.argv[3], encoding="utf-8"):
        if line.strip() and not line.startswith("#"):
            t, u = line.rstrip("\n").split("\t")
            if t == target:
                urls.append(u)
    if not urls:
        raise SystemExit(f"no objects.tsv rows for {target}")
    notes = [f"{len(urls)} object URLs of account A, every one DENIED for B"]

    if upstream:  # local runs only: the lab names resolve through a forwarding proxy
        h, p = upstream.rsplit(":", 1)
        api("network/action/setHttpProxy", host=h, port=p, realm="", username="", password="")
        api("network/action/setHttpProxyEnabled", enabled="true")

    # 1. a context with user B and the refusal detection, then the DENIED rules (no API sets them:
    #    export, add <accessControl>, import).
    cid = api("context/action/newContext", contextName=CTX)["contextId"]
    api("context/action/includeInContext", contextName=CTX, regex=re.escape(origin) + ".*")
    uid = api("users/action/newUser", contextId=cid, name="B")["userId"]
    api("users/action/setUserEnabled", contextId=cid, userId=uid, enabled="true")
    api(
        "authorization/action/setBasicAuthorizationDetectionMethod",
        contextId=cid,
        headerRegex=REFUSED_STATUS_LINE,
        bodyRegex=REFUSED_BODY,
        statusCode="-1",
        logicalOperator="OR",
    )
    xml_path = os.path.join(tempfile.gettempdir(), "acl.context")  # ZAP runs on this host
    api("context/action/exportContext", contextName=CTX, contextFile=xml_path)
    xml = open(xml_path, encoding="utf-8").read()

    def node_name(u: str) -> str:  # ZAP's sites-tree name: method, path leaf, query parameter names
        p = urlsplit(u)
        leaf = p.path.rstrip("/").split("/")[-1]
        q = "(" + ",".join(k for k, _ in parse_qsl(p.query)) + ")" if p.query else ""
        return f"GET:{leaf}{q}"

    rules = "".join(
        f"<rule>{uid}`DENIED`{base64.b64encode(node_name(u).encode()).decode()}`{u}</rule>"
        for u in urls
    )
    if xml.count("</authorization>") != 1:
        raise SystemExit("exported context has no single <authorization> element")
    xml = xml.replace(
        "</authorization>", f"</authorization><accessControl><rules>{rules}</rules></accessControl>"
    )
    open(xml_path, "w", encoding="utf-8").write(xml)
    api("context/action/removeContext", contextName=CTX)
    cid = api("context/action/importContext", contextFile=xml_path)["contextId"]
    users = api("users/view/usersList", contextId=cid)["usersList"]
    if [u.get("id") for u in users] != [uid]:
        raise SystemExit(f"imported context users {users}, expected [{uid}]")

    def as_account(acct: str, cookie: str, pages: list[str]) -> None:
        api(
            "replacer/action/addRule",
            description=f"as-{acct}",
            enabled="true",
            matchType="REQ_HEADER",
            matchRegex="false",
            matchString="Cookie",
            replacement=cookie,
        )
        for u in pages:
            api("core/action/accessUrl", url=u, followRedirects="false")
        api("replacer/action/removeRule", description=f"as-{acct}")

    # 2. the sites tree, as account A: each object URL once, A's cookie set by a replacer rule.
    as_account("a", sess["a"]["cookie"], urls)

    # 3. user B = the HTTP session ZAP learns from one request of the home page with B's cookie (a
    #    session made through the API has no cookie domain or path, and ZAP never sends it). Bound
    #    after the import: an import or a context removal drops a user's session binding.
    site = host if ":" in host else host + ":80"
    token, value = sess["b"]["cookie"].split("=", 1)
    api("httpSessions/action/addSessionToken", site=site, sessionToken=token)
    as_account("b", sess["b"]["cookie"], [origin + "/"])
    sess_b = [
        s["session"][0]
        for s in api("httpSessions/view/sessions", site=site)["sessions"]
        if (s["session"][1].get(token) or {}).get("value") == value
    ]
    if len(sess_b) != 1:
        raise SystemExit(f"ZAP learned {len(sess_b)} sessions with B's cookie, expected 1")
    api(
        "users/action/setAuthenticationCredentials",
        contextId=cid,
        userId=uid,
        authCredentialsConfigParams="sessionName=" + sess_b[0],
    )

    # 4. the access-control scan as B; alerts at risk High.
    api(
        "accessControl/action/scan",
        contextId=cid,
        userId=uid,
        scanAsUnAuthUser="false",
        raiseAlert="true",
        alertRiskLevel="3",
    )
    deadline = time.time() + 600
    time.sleep(1)
    while api("accessControl/view/getScanStatus", contextId=cid).get("getScanStatus") == "RUNNING":
        if time.time() > deadline:
            raise SystemExit("access control scan did not finish")
        time.sleep(1)

    alerts = []
    for a in api("core/view/alerts", baseurl=origin)["alerts"]:
        if int(a.get("pluginId", "0")) != ACL_RULE:
            continue
        u = urlsplit(a["url"])
        alerts.append(
            {
                "check": "active_idor",
                "rule": ACL_RULE,
                "name": a.get("name", ""),
                "risk": a.get("risk", ""),
                "confidence": a.get("confidence", ""),
                "method": a.get("method", ""),
                "location": f"{u.scheme}://{u.netloc}{u.path}",
                "evidence": (a.get("evidence") or "")[:200],
                "attack": "",
                "other": (a.get("other") or "")[:400],
            }
        )
    notes.append(f"access control: {len(alerts)} improper-authorization alerts as B")
    json.dump({origin: {"alerts": alerts, "notes": notes}}, sys.stdout, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
