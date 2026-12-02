#!/usr/bin/env python3
"""Minimal WebSocket client for the real-server tests (stdlib only).

    ws.py URL --cacert CA --jar COOKIEJAR --origin ORIGIN [--timeout S] STEP...

Steps run in order:
    send:TEXT          send TEXT as a binary frame ("\\n" is a newline)
    json:JSON          send JSON as a text frame
    expect:SUBSTRING   read until the received data contains SUBSTRING
    wait:SECONDS       read for SECONDS

Everything received (binary as UTF-8, text frames verbatim) is printed at the
end. Exit status 0 when every expect matched, 1 otherwise.
"""

import base64
import os
import socket
import ssl
import struct
import sys
import time
import urllib.parse


def cookies(jar, host):
    out = []
    try:
        with open(jar, encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\n")
                if line.startswith("#HttpOnly_"):
                    line = line[len("#HttpOnly_"):]
                elif not line or line.startswith("#"):
                    continue
                parts = line.split("\t")
                if len(parts) == 7 and host.endswith(parts[0].lstrip(".")):
                    out.append(f"{parts[5]}={parts[6]}")
    except FileNotFoundError:
        pass
    return "; ".join(out)


def frame(opcode, payload):
    mask = os.urandom(4)
    head = bytes([0x80 | opcode])
    n = len(payload)
    if n < 126:
        head += bytes([0x80 | n])
    elif n < 65536:
        head += bytes([0x80 | 126]) + struct.pack(">H", n)
    else:
        head += bytes([0x80 | 127]) + struct.pack(">Q", n)
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


class Conn:
    def __init__(self, url, cacert, jar, origin):
        u = urllib.parse.urlsplit(url)
        port = u.port or (443 if u.scheme == "wss" else 80)
        raw = socket.create_connection((u.hostname, port), timeout=30)
        if u.scheme == "wss":
            ctx = ssl.create_default_context(cafile=cacert)
            ctx.check_hostname = False  # the bootstrap certificate is pinned by file
            raw = ctx.wrap_socket(raw, server_hostname=u.hostname)
        self.s = raw
        self.buf = b""
        key = base64.b64encode(os.urandom(16)).decode()
        path = u.path + ("?" + u.query if u.query else "")
        req = (
            f"GET {path} HTTP/1.1\r\nHost: {u.hostname}:{port}\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
            f"Origin: {origin}\r\nCookie: {cookies(jar, u.hostname)}\r\n\r\n"
        )
        self.s.sendall(req.encode())
        while b"\r\n\r\n" not in self.buf:
            chunk = self.s.recv(4096)
            if not chunk:
                raise SystemExit("handshake: connection closed")
            self.buf += chunk
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        status = head.split(b"\r\n", 1)[0].decode()
        if " 101 " not in status:
            raise SystemExit(f"handshake refused: {status}\n{self.buf.decode(errors='replace')}")

    def _read(self, n, deadline):
        while len(self.buf) < n:
            self.s.settimeout(max(0.05, deadline - time.time()))
            chunk = self.s.recv(65536)
            if not chunk:
                raise EOFError
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self, deadline):
        """One message as (opcode, bytes), or None on timeout."""
        try:
            b0, b1 = self._read(2, deadline)
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2, deadline))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8, deadline))[0]
            data = self._read(n, deadline + 30)
        except (socket.timeout, TimeoutError, ssl.SSLWantReadError):
            return None
        op = b0 & 0x0F
        if op == 9:
            self.s.sendall(frame(10, data))
            return (9, b"")
        return (op, data)

    def send(self, opcode, data):
        self.s.sendall(frame(opcode, data))


def main():
    args = sys.argv[1:]
    url = args.pop(0)
    opts = {"--cacert": None, "--jar": "", "--origin": "", "--timeout": "30"}
    steps = []
    while args:
        a = args.pop(0)
        if a in opts:
            opts[a] = args.pop(0)
        else:
            steps.append(a)
    timeout = float(opts["--timeout"])
    c = Conn(url, opts["--cacert"], opts["--jar"], opts["--origin"])
    seen = ""
    ok = True
    closed = False
    for step in steps:
        kind, _, arg = step.partition(":")
        if kind == "send":
            c.send(2, arg.replace("\\n", "\n").encode())
        elif kind == "json":
            c.send(1, arg.encode())
        elif kind in ("expect", "wait"):
            deadline = time.time() + (float(arg) if kind == "wait" else timeout)
            while (kind == "wait" or arg not in seen) and time.time() < deadline and not closed:
                try:
                    m = c.recv(deadline)
                except EOFError:
                    closed = True
                    continue
                if m is None:
                    continue
                op, data = m
                if op == 8:
                    closed = True
                elif op in (1, 2):
                    seen += data.decode("utf-8", errors="replace")
            if kind == "expect" and arg not in seen:
                ok = False
                print(f"--- expected {arg!r}, not received", file=sys.stderr)
                break
    print(seen)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
