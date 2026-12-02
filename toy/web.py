"""HTTP helpers shared by the OP and the RP.

The cookie flag `Secure` from docs/02-login.md is not set. These processes
speak http://127.0.0.1, and a browser drops a Secure cookie on an http
origin. HttpOnly and SameSite=Lax stay. docs/00-implementation.md records
this as a local-study deviation, not as the conformant deployment.
"""

from __future__ import annotations

import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs


class ReuseServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        try:
            self.server.app.handle(self, method)  # type: ignore[attr-defined]
        except Exception:
            traceback.print_exc()
            if not self.wfile.closed:
                try:
                    body = b"internal error\n"
                    self.send_response(500)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(body)
                except Exception:
                    return

    def log_message(self, fmt: str, *args: Any) -> None:
        name = getattr(self.server.app, "name", "toy")  # type: ignore[attr-defined]
        sys.stderr.write(f"{name}: {fmt % args}\n")

    def cookies(self) -> dict[str, str]:
        raw = self.headers.get("Cookie", "")
        found: dict[str, str] = {}
        for part in raw.split(";"):
            if "=" not in part:
                continue
            name, value = part.strip().split("=", 1)
            found[name] = value
        return found

    def form(self) -> dict[str, list[str]]:
        return parse_qs(self.body_text(), keep_blank_values=True)

    def body_text(self) -> str:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length < 0 or length > 65536:
            return ""
        return self.rfile.read(length).decode("utf-8", "replace")

    def respond(
        self,
        status: int,
        body: bytes,
        content_type: str,
        headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        sent_cache = False
        for name, value in headers or []:
            if name.lower() == "cache-control":
                sent_cache = True
            self.send_header(name, value)
        if not sent_cache:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def serve(app: Any, host: str, port: int) -> None:
    httpd = ReuseServer((host, port), Handler)
    httpd.app = app  # type: ignore[attr-defined]
    print(f"{app.name} listening on http://{host}:{port}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print(f"{app.name} stopped", flush=True)


def one(params: dict[str, list[str]], name: str) -> str | None:
    """Return the single value of a form or query field, or None."""
    values = params.get(name)
    if values is None or len(values) != 1:
        return None
    return values[0]


def cookie_header(name: str, value: str) -> tuple[str, str]:
    return (
        "Set-Cookie",
        f"{name}={value}; HttpOnly; SameSite=Lax; Path=/",
    )


def frame_headers() -> list[tuple[str, str]]:
    # docs/02-login.md, RFC 6749 section 10.13.
    return [
        ("Content-Security-Policy", "frame-ancestors 'none'"),
        ("X-Frame-Options", "DENY"),
    ]
