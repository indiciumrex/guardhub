"""The lab's domain registry: an RDAP server (RFC 9083) in the shape Verisign's .com server answers.

Dates are relative to now, so a target keeps its distance to the expiration. Every other domain is registered and
locked with a year left; a name listed in GONE is not registered.
"""

import json
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = "client transfer prohibited"
# domain: (days to the expiration or None for no date, status)
DOMAINS = {
    "dr-expired.lab.test": (-9, [LOCK]),
    "dr-soon.lab.test": (6, [LOCK]),
    "dr-sub.lab.test": (10, [LOCK]),
    "dr-unlocked.lab.test": (300, ["active"]),
    "dr-both.lab.test": (3, ["client delete prohibited"]),
    "dr-good.lab.test": (300, [LOCK]),
    "dr-month.lab.test": (20, [LOCK]),
    "dr-registry.lab.test": (300, ["server transfer prohibited"]),
    "dr-nodate.lab.test": (None, [LOCK]),
}
# third_party_scripts: domains of scripts
DOMAINS |= {"tp-redeem.test": (-40, ["redemption period"]), "tp-delete.test": (-75, ["pending delete"]),
            "tp-frame.test": (-70, ["pending delete"])}
GONE = {"dr-unknown.lab.test", "tp-gone.test", "tp-lost.test", "tp-css.test", "tp-preload.test"}


def entry(name: str) -> dict | None:
    if name in GONE:
        return None
    days, status = DOMAINS.get(name, (365, [LOCK]))
    now = datetime.now(UTC)

    def at(d: float) -> str:
        return (now + timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%SZ")

    events = [("registration", -1500), ("last changed", -60), ("registrar expiration", -30), ("last update of RDAP database", 0)]
    if days is not None:
        events.append(("expiration", days + 0.5))
    return {
        "objectClassName": "domain",
        "handle": "1_DOMAIN_TEST-LAB",
        "ldhName": name.upper(),
        "status": status,
        "entities": [{"objectClassName": "entity", "handle": "1", "roles": ["registrar"]}],
        "events": [{"eventAction": a, "eventDate": at(d)} for a, d in events],
        "secureDNS": {"delegationSigned": False},
        "rdapConformance": ["rdap_level_0", "icann_rdap_technical_implementation_guide_1", "icann_rdap_response_profile_1"],
    }


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        kind, _, name = self.path.strip("/").partition("/")
        found = entry(name.lower()) if kind == "domain" else None
        body = json.dumps(found or {"errorCode": 404, "title": "Not Found"}).encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "application/rdap+json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("", 80), Handler).serve_forever()
