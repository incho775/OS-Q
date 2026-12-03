#!/usr/bin/env python3
"""Ephemeral loopback-only HTTPS endpoint for CP-004/CP-005."""

from __future__ import annotations

import http.server
import pathlib
import ssl
import sys


if len(sys.argv) != 4:
    raise SystemExit("usage: https_server.py CERT KEY READY_FILE")

certificate, private_key, ready_path = sys.argv[1:]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib callback name
        if self.path != "/health":
            self.send_error(404)
            return
        payload = b'{"service":"osq-compat","status":"ok"}\n'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, _format: str, *_arguments: object) -> None:
        return


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain(certificate, private_key)
server.socket = context.wrap_socket(server.socket, server_side=True)
ready = pathlib.Path(ready_path)
ready.write_text(str(server.server_port) + "\n", encoding="ascii")
ready.chmod(0o600)
try:
    server.serve_forever(poll_interval=0.1)
finally:
    server.server_close()
