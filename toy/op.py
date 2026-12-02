"""Toy OpenID Provider.

Maps to the spec as follows:

  GET  /.well-known/openid-configuration   docs/09-discovery.md
  GET  /jwks                                docs/06-jwks.md
  GET  /authorize                           docs/01-authorization-request.md
  POST /login, POST /consent                docs/02-login.md
  302  redirect with code                   docs/03-authorization-code.md
  POST /token                               docs/04-token-endpoint.md
  ID token minted there                     docs/05-id-token.md
  GET/POST /userinfo                        docs/08-userinfo.md

The issuer is http://127.0.0.1:8080. Core section 2 requires an https issuer.
This process is the local-study exception recorded in docs/00-implementation.md.
The private key is generated at startup and is not written anywhere.
"""

from __future__ import annotations

import base64
import json
import re
import threading
import time
from urllib.parse import parse_qs, quote, unquote_plus, urlencode, urlsplit

from toy.jwt import new_rsa, ref, sign_jwt
from toy.util import env, eq, random_token, sha256_text
from toy.web import Handler, cookie_header, frame_headers, one, serve

HOST = "127.0.0.1"
PORT = 8080
ISSUER = f"http://{HOST}:{PORT}"
CLIENT_ID = "walkthrough-rp"
SUB = "248289761001"
NAME = "Jane Doe"
EMAIL = "janedoe@example.com"
CODE_TTL = 60
ACCESS_TTL = 3600
ID_TOKEN_TTL = 600
TX_TTL = 300
UNRESERVED = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")


class OP:
    name = "op"

    def __init__(self, user: str, password: str, client_secret: str, redirect_uri: str) -> None:
        self.user = user
        self.password = password
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.key, self.kid, self.jwk = new_rsa()
        self.lock = threading.Lock()
        self.tx: dict[str, dict] = {}
        self.sessions: dict[str, dict] = {}
        self.forms: dict[str, str] = {}
        self.codes: dict[str, dict] = {}
        self.access: dict[str, dict] = {}

    def handle(self, handler: Handler, method: str) -> None:
        path = urlsplit(handler.path).path
        if method == "GET" and path == "/.well-known/openid-configuration":
            self.discovery(handler)
        elif method == "GET" and path == "/jwks":
            self.jwks(handler)
        elif method == "GET" and path == "/authorize":
            self.authorize(handler)
        elif method == "POST" and path == "/login":
            self.login(handler)
        elif method == "POST" and path == "/consent":
            self.consent(handler)
        elif method == "POST" and path == "/token":
            self.token(handler)
        elif method in ("GET", "POST") and path == "/userinfo":
            self.userinfo(handler)
        else:
            handler.respond(404, b"not found\n", "text/plain; charset=utf-8")

    # docs/09-discovery.md
    def discovery(self, handler: Handler) -> None:
        document = {
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/authorize",
            "token_endpoint": f"{ISSUER}/token",
            "userinfo_endpoint": f"{ISSUER}/userinfo",
            "jwks_uri": f"{ISSUER}/jwks",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            "scopes_supported": ["openid", "profile", "email"],
            "claims_supported": [
                "iss",
                "sub",
                "aud",
                "exp",
                "iat",
                "auth_time",
                "nonce",
                "at_hash",
                "name",
                "email",
                "email_verified",
            ],
            "code_challenge_methods_supported": ["S256"],
        }
        handler.respond(
            200,
            _json(document),
            "application/json",
            [("Cache-Control", "max-age=60")],
        )

    # docs/06-jwks.md
    def jwks(self, handler: Handler) -> None:
        handler.respond(
            200,
            _json({"keys": [self.jwk]}),
            "application/json",
            [("Cache-Control", "public, max-age=300")],
        )

    # docs/01-authorization-request.md
    def authorize(self, handler: Handler) -> None:
        query = _query(handler.path)
        client_id = one(query, "client_id")
        redirect_uri = one(query, "redirect_uri")
        if client_id != CLIENT_ID or redirect_uri != self.redirect_uri:
            handler.respond(
                400,
                b"unknown client or redirect_uri\n",
                "text/plain; charset=utf-8",
            )
            return

        def fail(error: str, description: str, state: str | None) -> None:
            self._redirect_error(handler, error, description, state)

        state = one(query, "state")
        response_type = one(query, "response_type")
        if response_type is None:
            fail("invalid_request", "response_type is required", state)
            return
        if response_type != "code":
            fail("unsupported_response_type", "response_type must be code", state)
            return
        scope = one(query, "scope")
        if scope is None or "openid" not in scope.split(" "):
            fail("invalid_request", "openid scope is required", state)
            return
        nonce = one(query, "nonce")
        if not state or not nonce:
            fail("invalid_request", "state and nonce are required", state or None)
            return
        challenge = one(query, "code_challenge")
        method = one(query, "code_challenge_method")
        if method != "S256" or challenge is None or not UNRESERVED.fullmatch(challenge):
            fail("invalid_request", "S256 code_challenge required", state)
            return
        prompt, prompt_error = _prompt(one(query, "prompt"))
        if prompt_error:
            fail("invalid_request", prompt_error, state)
            return
        max_age = _max_age(one(query, "max_age"))
        if max_age is False:
            fail("invalid_request", "max_age must be a non-negative integer", state)
            return

        tx_id = random_token()
        self.tx[tx_id] = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scope.split(" "),
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "prompt": prompt,
            "max_age": max_age,
            "expires": time.time() + TX_TTL,
        }
        self._continue(handler, tx_id)

    # docs/02-login.md
    def login(self, handler: Handler) -> None:
        form = handler.form()
        tx_id = one(form, "request_id")
        if not self._csrf_ok(handler, one(form, "csrf")) or not self._live_tx(tx_id):
            handler.respond(400, b"csrf check failed\n", "text/plain; charset=utf-8")
            return
        username = one(form, "username") or ""
        password = one(form, "password") or ""
        user_ok = eq(username, self.user)
        password_ok = eq(password, self.password)
        if not (user_ok and password_ok):
            self._login_form(handler, tx_id, failed=True)
            return
        now = int(time.time())
        old = handler.cookies().get("op_session")
        if old:
            self.sessions.pop(old, None)
        sid = random_token()
        self.sessions[sid] = {"sub": SUB, "auth_time": now}
        self.tx[tx_id]["sub"] = SUB
        self.tx[tx_id]["auth_time"] = now
        self._consent_form(handler, tx_id, session_cookie=sid)

    def consent(self, handler: Handler) -> None:
        form = handler.form()
        tx_id = one(form, "request_id")
        if not self._csrf_ok(handler, one(form, "csrf")) or not self._live_tx(tx_id):
            handler.respond(400, b"csrf check failed\n", "text/plain; charset=utf-8")
            return
        decision = one(form, "decision")
        tx = self.tx[tx_id]
        if decision == "deny":
            self.tx.pop(tx_id, None)
            self._redirect_error(handler, "access_denied", "the user denied the request", tx["state"])
            return
        if decision != "allow" or "sub" not in tx:
            handler.respond(400, b"consent requires an authenticated transaction\n", "text/plain; charset=utf-8")
            return
        self._issue_code(handler, tx_id)

    # docs/03-authorization-code.md and docs/02-login.md
    def _continue(self, handler: Handler, tx_id: str) -> None:
        tx = self.tx[tx_id]
        session = self.sessions.get(handler.cookies().get("op_session", ""))
        now = int(time.time())
        needs_login = session is None or "login" in tx["prompt"]
        if session is not None and tx["max_age"] is not None:
            # max_age=0 is the same requirement as prompt=login (Core 3.1.2.1).
            age = now - int(session["auth_time"])
            if int(tx["max_age"]) == 0 or age > int(tx["max_age"]):
                needs_login = True
        if "none" in tx["prompt"]:
            error = "login_required" if needs_login else "consent_required"
            self.tx.pop(tx_id, None)
            self._redirect_error(handler, error, error, tx["state"])
            return
        if needs_login:
            self._login_form(handler, tx_id, failed=False)
            return
        tx["sub"] = session["sub"]
        tx["auth_time"] = session["auth_time"]
        self._consent_form(handler, tx_id, session_cookie=None)

    def _issue_code(self, handler: Handler, tx_id: str) -> None:
        tx = self.tx.pop(tx_id)
        code = random_token()
        self.codes[sha256_text(code)] = {
            "client_id": tx["client_id"],
            "redirect_uri": tx["redirect_uri"],
            "sub": tx["sub"],
            "scope": tx["scope"],
            "nonce": tx["nonce"],
            "auth_time": tx["auth_time"],
            "code_challenge": tx["code_challenge"],
            "code_challenge_method": tx["code_challenge_method"],
            "expires": time.time() + CODE_TTL,
            "used": False,
            "access_hash": None,
        }
        location = tx["redirect_uri"] + "?" + urlencode(
            {"code": code, "state": tx["state"]}, quote_via=quote
        )
        print(f"op: issued code for sub={tx['sub']}", flush=True)
        handler.respond(302, b"", "text/plain", [("Location", location)])

    # docs/04-token-endpoint.md, docs/05-id-token.md
    def token(self, handler: Handler) -> None:
        form = handler.form()
        authed = _basic(handler.headers.get("Authorization", ""))
        if authed is None or authed[0] != CLIENT_ID or not eq(authed[1], self.client_secret):
            _oauth_error(handler, 401, "invalid_client", authenticate=True)
            return
        if one(form, "grant_type") != "authorization_code":
            _oauth_error(handler, 400, "unsupported_grant_type")
            return
        body_client = one(form, "client_id")
        if body_client is not None and body_client != CLIENT_ID:
            _oauth_error(handler, 400, "invalid_grant")
            return
        code = one(form, "code")
        redirect_uri = one(form, "redirect_uri")
        verifier = one(form, "code_verifier")
        with self.lock:
            self._redeem(handler, code, redirect_uri, verifier)

    def _redeem(self, handler: Handler, code: str | None, redirect_uri: str | None, verifier: str | None) -> None:
        if code is None:
            _oauth_error(handler, 400, "invalid_grant")
            return
        record = self.codes.get(sha256_text(code))
        if record is None or record["expires"] < time.time():
            _oauth_error(handler, 400, "invalid_grant")
            return
        if record["used"]:
            if record["access_hash"]:
                self.access.pop(record["access_hash"], None)
            _oauth_error(handler, 400, "invalid_grant")
            return
        if record["client_id"] != CLIENT_ID or redirect_uri != record["redirect_uri"]:
            _oauth_error(handler, 400, "invalid_grant")
            return
        if verifier is None or not UNRESERVED.fullmatch(verifier):
            _oauth_error(handler, 400, "invalid_grant")
            return
        challenge = ref.s256_code_challenge(verifier)
        if not eq(challenge, record["code_challenge"]):
            _oauth_error(handler, 400, "invalid_grant")
            return

        record["used"] = True
        access_token = random_token()
        access_hash = sha256_text(access_token)
        record["access_hash"] = access_hash
        now = int(time.time())
        self.access[access_hash] = {
            "sub": record["sub"],
            "client_id": record["client_id"],
            "scope": record["scope"],
            "expires": now + ACCESS_TTL,
        }
        claims = {
            "iss": ISSUER,
            "sub": record["sub"],
            "aud": record["client_id"],
            "exp": now + ID_TOKEN_TTL,
            "iat": now,
            "auth_time": record["auth_time"],
            "nonce": record["nonce"],
            "at_hash": ref.at_hash(access_token),
        }
        body = {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TTL,
            "id_token": sign_jwt(self.key, self.kid, claims),
        }
        print(f"op: token ok sub={record['sub']}", flush=True)
        handler.respond(
            200,
            _json(body),
            "application/json",
            [("Cache-Control", "no-store"), ("Pragma", "no-cache")],
        )

    # docs/08-userinfo.md
    def userinfo(self, handler: Handler) -> None:
        if "access_token" in _query(handler.path):
            handler.respond(400, b"access_token in the query is not accepted\n", "text/plain; charset=utf-8")
            return
        token = _bearer(handler.headers.get("Authorization", ""))
        record = None if token is None else self.access.get(sha256_text(token))
        if record is None or record["expires"] < time.time():
            description = "The access token expired" if record else "The access token is missing or unknown"
            handler.respond(
                401,
                b"",
                "text/plain",
                [("WWW-Authenticate", f'Bearer error="invalid_token", error_description="{description}"')],
            )
            return
        claims: dict = {"sub": record["sub"]}
        if "profile" in record["scope"]:
            claims["name"] = NAME
        if "email" in record["scope"]:
            claims["email"] = EMAIL
            claims["email_verified"] = True
        handler.respond(200, _json(claims), "application/json")

    def _live_tx(self, tx_id: str | None) -> bool:
        if tx_id is None or tx_id not in self.tx:
            return False
        if self.tx[tx_id]["expires"] < time.time():
            self.tx.pop(tx_id, None)
            return False
        return True

    def _csrf_ok(self, handler: Handler, posted: str | None) -> bool:
        # docs/02-login.md. The cookie, not the transaction, binds the browser.
        fid = handler.cookies().get("op_form")
        if not fid or posted is None or fid not in self.forms:
            return False
        return eq(self.forms[fid], posted)

    def _arm_form(self, handler: Handler) -> tuple[str, list[tuple[str, str]]]:
        fid = handler.cookies().get("op_form")
        headers: list[tuple[str, str]] = []
        if not fid or fid not in self.forms:
            fid = random_token()
            headers.append(cookie_header("op_form", fid))
        csrf = random_token()
        self.forms[fid] = csrf
        return csrf, headers

    def _login_form(self, handler: Handler, tx_id: str, failed: bool) -> None:
        csrf, headers = self._arm_form(handler)
        note = "<p>Wrong username or password.</p>" if failed else ""
        body = f"""<!doctype html>
<html><head><title>Sign in</title></head><body>
<h1>Sign in</h1>
{note}
<form method="post" action="{ISSUER}/login">
<input type="hidden" name="request_id" value="{_esc(tx_id)}">
<input type="hidden" name="csrf" value="{_esc(csrf)}">
<label>Username <input name="username" autocomplete="username"></label>
<label>Password <input type="password" name="password" autocomplete="current-password"></label>
<button type="submit">Sign in</button>
</form>
</body></html>
"""
        handler.respond(
            200,
            body.encode(),
            "text/html; charset=utf-8",
            headers + frame_headers(),
        )

    def _consent_form(self, handler: Handler, tx_id: str, session_cookie: str | None) -> None:
        csrf, headers = self._arm_form(handler)
        if session_cookie is not None:
            headers.append(cookie_header("op_session", session_cookie))
        tx = self.tx[tx_id]
        host = urlsplit(tx["redirect_uri"]).netloc
        body = f"""<!doctype html>
<html><head><title>Consent</title></head><body>
<h1>Allow this client?</h1>
<p>client_id {_esc(tx["client_id"])}</p>
<p>redirect host {_esc(host)}</p>
<ul><li>sign-in (openid)</li><li>profile</li><li>email</li></ul>
<form method="post" action="{ISSUER}/consent">
<input type="hidden" name="request_id" value="{_esc(tx_id)}">
<input type="hidden" name="csrf" value="{_esc(csrf)}">
<button name="decision" value="allow" type="submit">Allow</button>
<button name="decision" value="deny" type="submit">Deny</button>
</form>
</body></html>
"""
        handler.respond(200, body.encode(), "text/html; charset=utf-8", headers + frame_headers())

    def _redirect_error(self, handler: Handler, error: str, description: str, state: str | None) -> None:
        params = {"error": error, "error_description": description}
        if state:
            params["state"] = state
        location = self.redirect_uri + "?" + urlencode(params, quote_via=quote)
        handler.respond(302, b"", "text/plain", [("Location", location)])


def _prompt(value: str | None) -> tuple[list[str], str | None]:
    if value is None or value == "":
        return [], None
    parts = value.split(" ")
    if "none" in parts and len(parts) > 1:
        return [], "prompt=none cannot be combined with another value"
    return parts, None


def _max_age(value: str | None) -> int | None | bool:
    if value is None:
        return None
    if not value.isdigit():
        return False
    return int(value)


def _basic(header: str) -> tuple[str, str] | None:
    # RFC 6749 section 2.3.1. Form-encode, then base64.
    scheme, _, rest = header.partition(" ")
    if scheme.lower() != "basic" or rest == "":
        return None
    try:
        raw = base64.b64decode(rest, validate=True).decode("utf-8")
    except Exception:
        return None
    client_id, sep, secret = raw.partition(":")
    if sep == "":
        return None
    return unquote_plus(client_id), unquote_plus(secret)


def _bearer(header: str) -> str | None:
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or token == "" or " " in token:
        return None
    return token


def _query(path: str) -> dict[str, list[str]]:
    return parse_qs(urlsplit(path).query, keep_blank_values=True)


def _oauth_error(handler: Handler, status: int, error: str, authenticate: bool = False) -> None:
    headers = [("Cache-Control", "no-store"), ("Pragma", "no-cache")]
    if authenticate:
        headers.append(("WWW-Authenticate", 'Basic realm="op"'))
    print(f"op: token rejected {error}", flush=True)
    handler.respond(status, _json({"error": error}), "application/json", headers)


def _json(document: dict) -> bytes:
    return json.dumps(document, separators=(",", ":")).encode("utf-8")


def _esc(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def main() -> None:
    app = OP(
        user=env("TOY_USER"),
        password=env("TOY_PASSWORD"),
        client_secret=env("TOY_CLIENT_SECRET"),
        redirect_uri=env("REDIRECT_URI"),
    )
    print(f"op: issuer {ISSUER}", flush=True)
    print(f"op: client_id {CLIENT_ID}", flush=True)
    print("op: signing key is in memory only", flush=True)
    serve(app, HOST, PORT)


if __name__ == "__main__":
    main()
