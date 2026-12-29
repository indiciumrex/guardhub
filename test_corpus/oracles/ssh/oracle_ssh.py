"""Independent ground truth for ssh_config (Gate L, CI header-truth). Lab origins only.

    python3 oracle_ssh.py ORIGIN [ORIGIN ...] > ssh.json

Not the scanner's method: ssh-audit, a separate SSH client, reads the server's offer and judges it.

    ssh_terrapin_vulnerable  ssh-audit's own verdict: an algorithm it marks with CVE-2023-48795
    ssh_weak_algorithms      ssh-audit marks the algorithm as failed, and the reason is one of those the standards
                             retire it for: a 1024-bit group or key, SHA-1 in a group exchange the client can steer
                             (RFC 9142), RC4 (RFC 8758), a 64-bit block (CVE-2016-2183), MD5 (RFC 6151), no encryption
    ssh_protocol_1_enabled   the protocol version in the name line, read here from the socket (RFC 4253 section 5.1)
    ssh_weak_host_key        ssh-audit's own key exchange for each host-key type: an RSA host key it reports as shorter
                             than 2048 bits and marks as failed

service-ports.txt names the targets with a server on port 22; those are waited for, so a slow start cannot pass
for "no server".

Output (merged by oracles/headers/compare.py): {origin: {"ssh_keys": ["<key>:<host:port>"], "notes": [...]}}.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

PORT = int(os.environ.get("SSH_PORT", "22"))
PORTS_FILE = "/o/service-ports.txt"
# names by the property they are retired for; ssh-audit must agree that the algorithm is a failure
RETIRED = re.compile(r"group1-sha1|group-exchange-sha1|rsa1024|ssh-dss|arcfour|(^|[^a-z])(3?des|blowfish|cast128|idea)-cbc|md5|^none$")
RSA_KEY = re.compile(r"^(rsa-sha2-(256|512)|ssh-rsa)$")


def name_line(host: str) -> str:
    """The server's name line, '' when nothing that speaks SSH answers."""
    try:
        with socket.create_connection((host, PORT), timeout=5) as s:
            data = b""
            while len(data) < 8192 and not re.search(rb"(?m)^SSH-[^\n]*\n", data):
                part = s.recv(1024)
                if not part:
                    break
                data += part
    except TimeoutError:
        return ""
    if data.startswith(b"HTTP/"):
        return ""
    m = re.search(rb"(?m)^(SSH-[^\r\n]*)\r?\n", data)
    return m.group(1).decode("ascii", "replace") if m else ""


def audit(host: str) -> dict:
    out = subprocess.run([sys.executable, "-m", "ssh_audit", "-j", "--skip-rate-test", "-p", str(PORT), host],
                         capture_output=True, text=True, timeout=120)
    return json.loads(out.stdout)


def judge(report: dict) -> set[str]:
    keys = set()
    for kind in ("kex", "key", "enc", "mac"):
        for a in report.get(kind) or []:
            notes = a.get("notes") or {}
            if "CVE-2023-48795" in json.dumps({k: v for k, v in notes.items() if k != "info"}):
                keys.add("ssh_terrapin_vulnerable")
            if notes.get("fail") and RETIRED.search(a["algorithm"]):
                keys.add("ssh_weak_algorithms")
            if (kind == "key" and RSA_KEY.match(a["algorithm"]) and notes.get("fail")
                    and isinstance(a.get("keysize"), int) and a["keysize"] < 2048):
                keys.add("ssh_weak_host_key")
    return keys


def declared() -> set[str]:
    out = set()
    if os.path.exists(PORTS_FILE):
        with open(PORTS_FILE, encoding="utf-8") as f:
            for ln in f:
                if ln.strip() and not ln.startswith("#") and str(PORT) in ln.split()[1:]:
                    out.add(ln.split()[0] + ".lab.test")
    return out


def truth(origin: str, expected: set[str]) -> dict:
    host = urlsplit(origin).hostname or ""
    deadline = time.time() + 180
    while True:
        try:
            name = name_line(host)
            break
        except OSError as e:
            if host not in expected:
                return {"ssh_keys": [], "notes": []}  # no server on port 22
            if time.time() > deadline:
                return {"ssh_keys": [], "notes": [f"fetch failed (ssh oracle): {host}:{PORT}: {e}"]}
            time.sleep(2)
    if not name:
        return {"ssh_keys": [], "notes": [f":{PORT} answers, but not with SSH"]}
    keys = {"ssh_protocol_1_enabled"} if name.split("-")[1].startswith("1.") else set()
    try:
        keys |= judge(audit(host))
    except (ValueError, KeyError, subprocess.TimeoutExpired) as e:
        return {"ssh_keys": [], "notes": [f"fetch failed (ssh oracle): ssh-audit on {host}:{PORT}: {type(e).__name__}"]}
    return {"ssh_keys": sorted(f"{k}:{host}:{PORT}" for k in keys), "notes": [f":{PORT} {name}"]}


if __name__ == "__main__":
    expected = declared()
    with ThreadPoolExecutor(4) as pool:
        print(json.dumps(dict(zip(sys.argv[1:], pool.map(lambda o: truth(o, expected), sys.argv[1:]), strict=True)), indent=1))
