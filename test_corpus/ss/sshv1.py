"""Stand-in for a very old SSH server (ssh_config, ss-v1): its name says 1.99, version 2 and version 1.

No maintained package can still be built with SSH version 1 (OpenSSH removed it in 2017), so only what such a
server says before the key exchange is imitated: the name line and SSH_MSG_KEXINIT (RFC 4253). Lab only.
"""

import os
import socketserver
import struct

LISTS = ["diffie-hellman-group14-sha256", "rsa-sha2-256", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]


def kexinit() -> bytes:
    body = b"\x14" + os.urandom(16) + b"".join(struct.pack(">I", len(x)) + x.encode() for x in LISTS) + bytes(5)
    pad = 8 - (5 + len(body)) % 8 + 8
    return struct.pack(">IB", 1 + len(body) + pad, pad) + body + bytes(pad)


class Hello(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self) -> None:
        try:
            self.wfile.write(b"SSH-1.99-OpenSSH_3.9p1\r\n")
            self.rfile.readline(255)
            self.wfile.write(kexinit())
            self.rfile.read(1)
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", int(os.environ.get("PORT", "22"))), Hello).serve_forever()  # noqa: S104 (lab container)
