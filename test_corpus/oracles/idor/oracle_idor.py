"""Independent IDOR / BOLA oracle for active_idor (Gate M), next to ZAP's Access Control
add-on (oracles/zap/oracle_zap_acl.py, compared in oracles/zap/compare.py).

    python3 oracle_idor.py SESSIONS_JSON OBJECTS_TSV > idor-truth.tsv

Not the scanner's method (no discovery, no page similarity): for every object URL of account A
listed in the lab's design data (objects.tsv), GET it as A, as B and without a session, and
classify with plain rules on the accounts' markers (the session file's "marker": text only that
account's data shows):

  not-a      A's own request does not show A's marker (not A's object)        -> no finding
  shared     A's own view also shows B's marker (an object of both)           -> no finding
  public     the anonymous request gets HTTP 200 with A's marker              -> no finding
  cross      B gets HTTP 200 with A's marker, anonymous does not              -> idor_cross_account_read
  protected  anything else (B refused, 404, a refusal page, B's own data)     -> no finding

Rows: target, location (scheme://host/path, as the check reports it), verdict, statuses A/B/anon.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # a redirect (e.g. to a login page) is an answer
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def get(url: str, cookie: str | None) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"Cookie": cookie} if cookie else {})
    try:
        with OPENER.open(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except OSError:
        return 0, ""


def main() -> int:
    s = json.load(open(sys.argv[1], encoding="utf-8"))
    a, b = s["a"], s["b"]
    for line in open(sys.argv[2], encoding="utf-8"):
        if not line.strip() or line.startswith("#"):
            continue
        target, url = line.rstrip("\n").split("\t")
        sa, ba = get(url, a["cookie"])
        sb, bb = get(url, b["cookie"])
        sn, bn = get(url, None)
        ma = a["marker"]
        if sa != 200 or ma not in ba:
            verdict = "not-a"
        elif b["marker"] in ba:
            verdict = "shared"
        elif sn == 200 and ma in bn:
            verdict = "public"
        elif sb == 200 and ma in bb:
            verdict = "cross"
        else:
            verdict = "protected"
        u = urllib.parse.urlsplit(url)
        print(f"{target}\t{u.scheme}://{u.netloc}{u.path}\t{verdict}\t{sa}/{sb}/{sn}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
