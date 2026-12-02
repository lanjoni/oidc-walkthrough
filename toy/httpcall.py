"""Outbound HTTP for the RP. Redirects are not followed.

A redirect would send the bearer token, or the code, to a URL the discovery
document did not name. docs/08-userinfo.md.
"""

from __future__ import annotations

import http.client
from urllib.parse import urlsplit


def call(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, list[tuple[str, str]], bytes]:
    parts = urlsplit(url)
    if parts.scheme != "http" or not parts.hostname or parts.port is None:
        raise RuntimeError(f"this toy only calls http URLs with a port, got {url}")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        payload = response.read()
        return response.status, response.getheaders(), payload
    finally:
        conn.close()
