"""Serve the HARVESTR workspace on a private loopback port."""

from __future__ import annotations

import json
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from capture_view import build_capture_view
from evidence import build_evidence_packet


ASSETS = Path(__file__).resolve().parent / "gui"
MAX_CAPTURE_BYTES = 64 * 1024 * 1024
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/graph.js": ("graph.js", "text/javascript; charset=utf-8"),
    "/graph-model.js": ("graph-model.js", "text/javascript; charset=utf-8"),
    "/workspace-model.js": ("workspace-model.js", "text/javascript; charset=utf-8"),
    "/flow-diff.js": ("flow-diff.js", "text/javascript; charset=utf-8"),
    "/demo.har": ("demo.har", "application/json; charset=utf-8"),
    "/explanations.js": ("explanations.js", "text/javascript; charset=utf-8"),
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
)


class WorkspaceHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(20)
        super().setup()

    def log_message(self, *_):
        pass

    def _send(self, status: int, content_type: str, content: bytes) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, status: int, value: object) -> None:
        self._send(status, "application/json; charset=utf-8", json.dumps(value, separators=(",", ":")).encode())

    def _local_request(self) -> bool:
        authority = f"127.0.0.1:{self.server.server_port}"
        if self.headers.get("Host") == authority and self.headers.get("Origin") in (None, f"http://{authority}"):
            return True
        self._json(403, {"error": "Open this workspace using its printed local address."})
        return False

    def _analyze(self, content: bytes) -> None:
        try:
            document = json.loads(content)
        except (ValueError, RecursionError):
            self._json(400, {"error": "This file could not be read as HAR JSON."})
            return
        try:
            result = build_capture_view(document, self.server.session_names)
        except (ValueError, RecursionError):
            self._json(400, {"error": "The capture contains an invalid HAR structure or URL."})
            return
        self._json(200, result)

    def _export_evidence(self, content: bytes) -> None:
        try:
            document = json.loads(content)
            if not isinstance(document, dict):
                raise ValueError("Expected evidence object.")
            packet = build_evidence_packet(document.get("captures"), document.get("groups"))
        except (ValueError, RecursionError):
            self._json(400, {"error": "Could not generate a packet from the selected finding evidence."})
            return
        self._json(200, packet)

    def do_GET(self):
        if not self._local_request():
            return
        if self.path == "/api/demo":
            self._analyze((ASSETS / "demo.har").read_bytes())
        elif self.path in STATIC_FILES:
            name, content_type = STATIC_FILES[self.path]
            self._send(200, content_type, (ASSETS / name).read_bytes())
        elif self.path == "/favicon.ico":
            self._send(204, "text/plain", b"")
        else:
            self._json(404, {"error": "Page unavailable."})

    def do_POST(self):
        if not self._local_request():
            return
        if self.path not in ("/api/capture", "/api/evidence"):
            self._json(404, {"error": "Page unavailable."})
            return
        if self.headers.get_content_type() != "application/json":
            self._json(415, {"error": "Expected JSON data."})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            size = 0
        if size <= 0 or size > MAX_CAPTURE_BYTES:
            self._json(413, {"error": "The request must be between 1 byte and 64 MiB."})
            return
        try:
            content = self.rfile.read(size)
        except TimeoutError:
            self._json(408, {"error": "The HAR upload timed out. Try opening it again."})
            return
        if len(content) != size:
            self._json(400, {"error": "The HAR upload was incomplete."})
            return
        if self.path == "/api/evidence":
            self._export_evidence(content)
        else:
            self._analyze(content)


class WorkspaceServer(ThreadingHTTPServer):
    def __init__(self, session_names: list[str]):
        self.session_names = session_names
        super().__init__(("127.0.0.1", 0), WorkspaceHandler)


def run_gui(session_names: list[str]) -> None:
    with WorkspaceServer(session_names) as workspace:
        url = f"http://127.0.0.1:{workspace.server_port}/"
        print(f"HARVESTR workspace: {url}", flush=True)
        webbrowser.open(url)
        try:
            workspace.serve_forever()
        except KeyboardInterrupt:
            pass
