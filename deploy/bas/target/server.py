"""Inert, read-only HTTP/TLS/TCP mock application target for hecate-bas-lab.

Serves bounded static responses for application-scoped BAS probes (web endpoints,
auth-header canaries, and TCP service handshakes) inside the internal
``hecate-bas-lab`` network. Never executes client input or writes to disk.
"""

from __future__ import annotations

import json
import os
import re
import signal
import socketserver
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY_BYTES = 4096
CERT_PATH = os.environ.get("HECATE_TARGET_CERT", "/opt/hecate-target/cert.pem")
KEY_PATH = os.environ.get("HECATE_TARGET_KEY", "/opt/hecate-target/key.pem")
_MALFORMED_B64_RE = re.compile(r"=[A-Za-z0-9+/]")


class _InertAppHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        # Avoid logging raw Authorization headers or probe bodies.
        sys.stderr.write(f"[hecate-bas-target] {self.command} {self.path.split('?', 1)[0]}\n")

    def _send_json(self, code: int, payload: dict[str, object]) -> None:
        body = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, code: int, text: str) -> None:
        body = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _handle_request(self) -> None:
        raw_len = self.headers.get("Content-Length") or "0"
        try:
            length = max(0, min(int(raw_len), MAX_BODY_BYTES))
        except ValueError:
            length = 0
        if length > 0:
            self.rfile.read(length)

        path = self.path.split("?", 1)[0]
        auth_header = self.headers.get("Authorization") or ""
        auth_scheme = auth_header.split(" ", 1)[0] if auth_header else ""
        auth_token = auth_header.split(" ", 1)[1].strip() if " " in auth_header else ""

        if path in {"/", "/health"}:
            self._send_json(200, {"service": "hecate-bas-target", "status": "ok", "endpoint": path})
            return
        if path == "/latest/meta-data/":
            self._send_text(200, "ami-hecate-lab-inert\n")
            return
        if path == "/artifact":
            self._send_text(200, "hecate-bas-lab-artifact\n")
            return
        if path in {"/ping.php", "/vpn/index.html", "/jsonapi/user/login"}:
            self._send_json(
                200,
                {
                    "service": "hecate-bas-target",
                    "status": "ok",
                    "endpoint": path,
                    "method": self.command,
                },
            )
            return
        if path == "/api/v1/auth-canary":
            self._send_json(
                200,
                {
                    "service": "hecate-bas-target",
                    "status": "ok",
                    "endpoint": path,
                    "auth_header_present": bool(auth_header),
                    "auth_scheme": auth_scheme,
                    "canary_bearer_matched": auth_token == "hecate-bas-canary-token",
                    "malformed_b64_padding": bool(_MALFORMED_B64_RE.search(auth_token)),
                },
            )
            return
        self._send_json(
            404, {"service": "hecate-bas-target", "status": "not_found", "endpoint": path}
        )

    def do_GET(self) -> None:
        self._handle_request()

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    def do_POST(self) -> None:
        self._handle_request()


class _ReusableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class _HandshakeTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _HandshakeHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(2.0)
        self.wfile.write(b"HECATE-LAB-HANDSHAKE 1.0 OK\r\n")
        self.wfile.flush()
        try:
            line = self.rfile.readline(256)
        except OSError:
            return
        if line.strip().upper().startswith(b"PING"):
            self.wfile.write(b"PONG\r\n")
            self.wfile.flush()


def main() -> int:
    http_8080 = _ReusableHTTPServer(("0.0.0.0", 8080), _InertAppHandler)
    http_8888 = _ReusableHTTPServer(("0.0.0.0", 8888), _InertAppHandler)
    https_8443 = _ReusableHTTPServer(("0.0.0.0", 8443), _InertAppHandler)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=CERT_PATH, keyfile=KEY_PATH)
    https_8443.socket = ctx.wrap_socket(https_8443.socket, server_side=True)

    tcp_2222 = _HandshakeTCPServer(("0.0.0.0", 2222), _HandshakeHandler)

    servers = [http_8080, http_8888, https_8443, tcp_2222]
    stop_event = threading.Event()

    def _shutdown(_signum: int, _frame: object) -> None:
        stop_event.set()
        for srv in servers:
            threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    sys.stderr.write(
        "[hecate-bas-target] listening on 8080/http, 8888/http, 8443/https, 2222/tcp\n"
    )
    stop_event.wait()
    for srv in servers:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
