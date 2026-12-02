"""One local login, plus a tampered-token check.

Starts the OP and the RP as child processes with a generated password and
client secret. Those values stay in the child environments. Nothing is written
to disk except the processes' own logs under the system temp directory.

The cookie jar is per host, not per port, because a browser stores cookies
that way. Both processes bind 127.0.0.1.
"""

from __future__ import annotations

import http.client
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, quote_plus, urlencode, urlsplit

from toy.jwt import new_rsa, public_key_from_jwk, ref, sign_jwt, verify_rs256

ROOT = Path(__file__).resolve().parents[1]
OP = "http://127.0.0.1:8080"
RP = "http://127.0.0.1:8081"
REDIRECT = f"{RP}/callback"
USER = "jane"


class Jar:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    def store(self, headers: list[tuple[str, str]]) -> None:
        for name, value in headers:
            if name.lower() != "set-cookie":
                continue
            pair = value.split(";", 1)[0]
            cookie_name, sep, cookie_value = pair.partition("=")
            if sep:
                self.values[cookie_name] = cookie_value

    def header(self) -> str:
        return "; ".join(f"{name}={value}" for name, value in self.values.items())


def request(
    url: str,
    jar: Jar,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, str | None, bytes, list[tuple[str, str]]]:
    parts = urlsplit(url)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    outbound = dict(headers or {})
    cookie = jar.header()
    if cookie:
        outbound["Cookie"] = cookie
    conn.request(method, path, body=body, headers=outbound)
    response = conn.getresponse()
    payload = response.read()
    response_headers = response.getheaders()
    status = response.status
    location = response.getheader("Location")
    conn.close()
    jar.store(response_headers)
    return status, location, payload, response_headers


def hidden(html: str, name: str) -> str:
    needle = f'name="{name}" value="'
    start = html.find(needle)
    if start < 0:
        raise SystemExit(f"form field {name} not found")
    rest = html[start + len(needle) :]
    return rest.split('"', 1)[0]


def wait_until(url: str, jar: Jar) -> None:
    last = "not up"
    for _ in range(100):
        try:
            status, _location, body, _headers = request(url, jar)
            if status == 200:
                return
            last = f"HTTP {status} {body[:120]!r}"
        except OSError as exc:
            last = str(exc)
        time.sleep(0.05)
    raise SystemExit(f"timed out waiting for {url}: {last}")


def tamper_check() -> None:
    key, kid, jwk = new_rsa()
    token = sign_jwt(
        key,
        kid,
        {
            "iss": "http://127.0.0.1:8080",
            "sub": "248289761001",
            "aud": "walkthrough-rp",
            "exp": 4_000_000_000,
            "iat": 1_700_000_000,
            "nonce": "n",
        },
    )
    verify_rs256(public_key_from_jwk(jwk), token)
    head, payload, signature = token.split(".")
    flipped = "A" if payload[-1] != "A" else "B"
    bad = f"{head}.{payload[:-1]}{flipped}.{signature}"
    try:
        verify_rs256(public_key_from_jwk(jwk), bad)
    except ref.IdTokenRejected as exc:
        if exc.check != "signature":
            raise SystemExit(f"tampered token failed {exc.check}, expected signature")
        return
    raise SystemExit("tampered ID token was accepted")


def login(password: str, client_secret: str) -> None:
    jar = Jar()
    wait_until(OP + "/.well-known/openid-configuration", jar)
    wait_until(RP + "/", jar)
    status, _location, body, _headers = request(OP + "/.well-known/openid-configuration", jar)
    document = json.loads(body)
    if document["issuer"] != OP:
        raise SystemExit(f"issuer {document['issuer']!r}")
    jwks_status, _location, jwks_body, _headers = request(document["jwks_uri"], jar)
    if jwks_status != 200:
        raise SystemExit(f"jwks HTTP {jwks_status}")
    keys = json.loads(jwks_body)["keys"]
    if keys[0]["alg"] != "RS256" or keys[0]["use"] != "sig" or keys[0]["e"] != "AQAB":
        raise SystemExit(f"unexpected jwk {keys[0]}")
    print("e2e: discovery and jwks ok")

    status, location, _body, _headers = request(RP + "/login", jar)
    if status != 302 or not location:
        raise SystemExit(f"rp /login -> {status} {location}")
    print("e2e: rp redirected to the authorization endpoint")

    status, _location, body, _headers = request(location, jar)
    if status != 200:
        raise SystemExit(f"authorize -> {status}")
    html = body.decode()
    print("e2e: op showed the login form")

    posted = urlencode(
        {
            "request_id": hidden(html, "request_id"),
            "csrf": hidden(html, "csrf"),
            "username": USER,
            "password": password,
        }
    ).encode()
    status, _location, body, _headers = request(
        OP + "/login",
        jar,
        "POST",
        {"Content-Type": "application/x-www-form-urlencoded"},
        posted,
    )
    if status != 200 or b"Allow" not in body:
        raise SystemExit(f"login -> {status} {body[:200]!r}")
    html = body.decode()
    print("e2e: op showed consent")

    posted = urlencode(
        {
            "request_id": hidden(html, "request_id"),
            "csrf": hidden(html, "csrf"),
            "decision": "allow",
        }
    ).encode()
    status, location, body, _headers = request(
        OP + "/consent",
        jar,
        "POST",
        {"Content-Type": "application/x-www-form-urlencoded"},
        posted,
    )
    if status != 302 or not location or not location.startswith(REDIRECT):
        raise SystemExit(f"consent -> {status} {location} {body[:200]!r}")
    print("e2e: op redirected to the rp with a code")

    query = parse_qs(urlsplit(location).query)
    code = query["code"][0]
    bad = urlencode(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT,
            "client_id": "walkthrough-rp",
            "code_verifier": "a" * 43,
        }
    ).encode()
    basic = base64_basic("walkthrough-rp", client_secret)
    status, _location, body, headers = request(
        OP + "/token",
        jar,
        "POST",
        {"Content-Type": "application/x-www-form-urlencoded", "Authorization": basic},
        bad,
    )
    if status != 400 or json.loads(body).get("error") != "invalid_grant":
        raise SystemExit(f"bad pkce -> {status} {body!r}")
    cache = {name.lower(): value.lower() for name, value in headers}
    if "no-store" not in cache.get("cache-control", ""):
        raise SystemExit("token error missed Cache-Control: no-store")
    print("e2e: wrong code_verifier rejected with invalid_grant, code not consumed")

    status, _location, body, _headers = request(location, jar)
    page = body.decode()
    if status != 200:
        raise SystemExit(f"callback -> {status} {page}")
    for needle in (
        "248289761001",
        "Jane Doe",
        "janedoe@example.com",
        "true",
        OP,
        "walkthrough-rp",
        "ID token checked: signature, iss, aud, exp, iat, nonce, at_hash.",
    ):
        if needle not in page:
            raise SystemExit(f"success page missing {needle!r}\n{page}")
    print("e2e: rp accepted the ID token and UserInfo")
    print(page)


def base64_basic(client_id: str, secret: str) -> str:
    import base64

    raw = f"{quote_plus(client_id)}:{quote_plus(secret)}"
    return "Basic " + base64.b64encode(raw.encode()).decode()


def main() -> None:
    tamper_check()
    print("e2e: tampered signature rejected")
    password = secrets.token_urlsafe(18)
    client_secret = secrets.token_urlsafe(24)
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env.update(
        {
            "TOY_USER": USER,
            "TOY_PASSWORD": password,
            "TOY_CLIENT_SECRET": client_secret,
            "OP_ISSUER": OP,
            "CLIENT_ID": "walkthrough-rp",
            "CLIENT_SECRET": client_secret,
            "REDIRECT_URI": REDIRECT,
        }
    )
    with tempfile.TemporaryDirectory() as tmp:
        op_log = open(Path(tmp) / "op.log", "w")
        rp_log = open(Path(tmp) / "rp.log", "w")
        op = subprocess.Popen(
            [sys.executable, "-m", "toy.op"],
            cwd=ROOT,
            env=env,
            stdout=op_log,
            stderr=subprocess.STDOUT,
        )
        rp = subprocess.Popen(
            [sys.executable, "-m", "toy.rp"],
            cwd=ROOT,
            env=env,
            stdout=rp_log,
            stderr=subprocess.STDOUT,
        )
        try:
            login(password, client_secret)
            op_log.flush()
            rp_log.flush()
            rp_text = (Path(tmp) / "rp.log").read_text()
            if "rp: accepted iss=" not in rp_text:
                raise SystemExit("rp log did not record an accepted ID token\n" + rp_text)
        except BaseException:
            op_log.flush()
            rp_log.flush()
            sys.stderr.write("\n----- op log -----\n")
            sys.stderr.write((Path(tmp) / "op.log").read_text())
            sys.stderr.write("\n----- rp log -----\n")
            sys.stderr.write((Path(tmp) / "rp.log").read_text())
            raise
        finally:
            for proc in (op, rp):
                proc.terminate()
            for proc in (op, rp):
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            op_log.close()
            rp_log.close()


if __name__ == "__main__":
    main()
