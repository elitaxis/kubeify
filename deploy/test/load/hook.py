#!/usr/bin/env python3
"""Webhook receiver for the chaos test: appends every POST (time, event kind,
subject, the whole JSON body) as one JSON line to --out and answers 204.
Standard library only; listens on the Docker bridge address of the test
host so the control plane's generic-webhook channel can reach it."""

import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=18099)
    p.add_argument("--bind", default="172.17.0.1")
    p.add_argument("--out", required=True)
    a = p.parse_args()

    class H(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 (http.server API)
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""
            try:
                body = json.loads(raw)
            except ValueError:
                body = {"raw": raw.decode(errors="replace")[:2000]}
            line = {"t": round(time.time(), 1), "body": body,
                    "headers": {k: v for k, v in self.headers.items() if k.lower().startswith("x-")}}
            with open(a.out, "a") as f:
                f.write(json.dumps(line, sort_keys=True) + "\n")
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    ThreadingHTTPServer((a.bind, a.port), H).serve_forever()


if __name__ == "__main__":
    main()
