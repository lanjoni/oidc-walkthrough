"""Toy relying party.

Maps to the spec as follows:

  startup discovery and issuer check     docs/09-discovery.md
  GET /login                             docs/01-authorization-request.md
  GET /callback, state, then the code    docs/03-authorization-code.md
  POST to the token endpoint             docs/04-token-endpoint.md
  ID token checks, then a session        docs/05-id-token.md, docs/06-jwks.md
  UserInfo, then sub comparison          docs/07-access-token-and-id-token.md
                                         docs/08-userinfo.md

The access token stays in the server-side session. It is not rendered.
"""

from __future__ import annotations

import base64
import json
import time
from urllib.parse import quote, quote_plus, urlencode, urlsplit

from toy.httpcall import call
from toy.jwt import header_untrusted, public_key_from_jwk, ref, verify_rs256
from toy.util import env, eq, random_token
from toy.web import cookie_header, one, serve

HOST = "127.0.0.1"
PORT = 8081
REDIRECT_URI = f"http://{HOST}:{PORT}/callback"
CLIENT_ID = "walkthrough-rp"


class RP:
    name = "rp"

    def __init__(self, issuer: str, client_secret: str) -> None:
        self.issuer = issuer
        self.client_secret = client_secret
        self.records: dict[str, dict] = {}
        self.keys: list[dict] = []
        self.authorization_endpoint = ""
        self.token_endpoint = ""
        self.userinfo_endpoint = ""
        self.jwks_uri = ""
        self._discover()

    def handle(self, handler, method: str) -> None:
        path = urlsplit(handler.path).path
        if method == "GET" and path == "/login":
            self.start(handler)
        elif method == "GET" and path == "/callback":
            self.callback(handler)
        elif method == "GET" and path == "/":
            self.home(handler)
        else:
            handler.respond(404, b"not found\n", "text/plain; charset=utf-8")

    # docs/09-discovery.md
    def _discover(self) -> None:
        url = self.issuer + "/.well-known/openid-configuration"
        deadline = time.time() + 5
        last = "not up"
        document = None
        while time.time() < deadline:
            try:
                status, _headers, body = call(url)
                if status == 200:
                    document = json.loads(body)
                    break
                last = f"HTTP {status}"
            except OSError as exc:
                last = str(exc)
            time.sleep(0.05)
        if document is None:
            raise SystemExit(f"discovery failed: {last}")
        if document.get("issuer") != self.issuer:
            raise SystemExit(
                f"discovery issuer {document.get('issuer')!r} != {self.issuer!r}"
            )
        methods = document.get("code_challenge_methods_supported") or []
        if "S256" not in methods:
            raise SystemExit("discovery does not advertise S256")
        algs = document.get("id_token_signing_alg_values_supported") or []
        if "RS256" not in algs:
            raise SystemExit("discovery does not advertise RS256")
        self.authorization_endpoint = document["authorization_endpoint"]
        self.token_endpoint = document["token_endpoint"]
        self.userinfo_endpoint = document["userinfo_endpoint"]
        self.jwks_uri = document["jwks_uri"]
        self._fetch_jwks(fatal=True)
        print(f"rp: discovery issuer {self.issuer}", flush=True)

    def _fetch_jwks(self, fatal: bool = False) -> None:
        status, _headers, body = call(self.jwks_uri)
        if status != 200:
            if fatal:
                raise SystemExit(f"jwks fetch failed: HTTP {status}")
            raise ref.IdTokenRejected("jwks")
        loaded = []
        for jwk in json.loads(body).get("keys", []):
            if jwk.get("kty") != "RSA":
                continue
            if jwk.get("use") not in (None, "sig"):
                continue
            if jwk.get("alg") not in (None, "RS256"):
                continue
            if not isinstance(jwk.get("kid"), str):
                continue
            loaded.append({"kid": jwk["kid"], "key": public_key_from_jwk(jwk)})
        self.keys = loaded

    # docs/01-authorization-request.md
    def start(self, handler) -> None:
        state = random_token()
        nonce = random_token()
        verifier = random_token()
        sid = random_token()
        self.records[sid] = {
            "kind": "tx",
            "state": state,
            "nonce": nonce,
            "verifier": verifier,
            "issuer": self.issuer,
        }
        query = urlencode(
            {
                "response_type": "code",
                "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT_URI,
                "scope": "openid profile email",
                "state": state,
                "nonce": nonce,
                "code_challenge": ref.s256_code_challenge(verifier),
                "code_challenge_method": "S256",
            },
            quote_via=quote,
        )
        location = self.authorization_endpoint + "?" + query
        handler.respond(
            302,
            b"",
            "text/plain",
            [("Location", location), cookie_header("rp_session", sid)],
        )

    # docs/03-authorization-code.md through docs/08-userinfo.md
    def callback(self, handler) -> None:
        query = _query(handler.path)
        sid = handler.cookies().get("rp_session")
        record = self.records.get(sid) if sid else None
        if record is None or record.get("kind") != "tx":
            handler.respond(400, _page("No login is in progress."), "text/html; charset=utf-8")
            return
        error = one(query, "error")
        if error is not None:
            self.records.pop(sid, None)
            handler.respond(400, _page(f"OP returned {error}."), "text/html; charset=utf-8")
            return
        returned_iss = one(query, "iss")
        if returned_iss is not None and not eq(returned_iss, record["issuer"]):
            self.records.pop(sid, None)
            handler.respond(400, _page("iss in the callback does not match."), "text/html; charset=utf-8")
            return
        state = one(query, "state")
        if state is None or not eq(state, record["state"]):
            self.records.pop(sid, None)
            print("rp: state mismatch, token endpoint not called", flush=True)
            handler.respond(400, _page("state did not match this browser."), "text/html; charset=utf-8")
            return
        code = one(query, "code")
        if code is None:
            self.records.pop(sid, None)
            handler.respond(400, _page("callback had no code."), "text/html; charset=utf-8")
            return
        verifier = record.pop("verifier")
        try:
            token = self._token(code, verifier)
            claims, kid = self._id_token(token["id_token"], token["access_token"], record)
            profile = self._userinfo(token["access_token"], claims["sub"])
        except ref.IdTokenRejected as exc:
            self.records.pop(sid, None)
            print(f"rp: rejected {exc.check}", flush=True)
            handler.respond(400, _page(f"ID token rejected ({exc.check})."), "text/html; charset=utf-8")
            return
        except TokenRejected as exc:
            self.records.pop(sid, None)
            print(f"rp: token error {exc}", flush=True)
            handler.respond(400, _page(str(exc)), "text/html; charset=utf-8")
            return
        self.records[sid] = {
            "kind": "user",
            "iss": claims["iss"],
            "sub": claims["sub"],
            "aud": CLIENT_ID,
            "profile": profile,
            "access_token": token["access_token"] if profile is not None else None,
        }
        print(
            f"rp: accepted iss={claims['iss']} sub={claims['sub']} aud={CLIENT_ID} kid={kid}",
            flush=True,
        )
        handler.respond(200, _session_page(self.records[sid]), "text/html; charset=utf-8")

    def home(self, handler) -> None:
        sid = handler.cookies().get("rp_session")
        record = self.records.get(sid) if sid else None
        if record is None or record.get("kind") != "user":
            handler.respond(
                200,
                b"<!doctype html><p><a href=\"/login\">Sign in</a></p>",
                "text/html; charset=utf-8",
            )
            return
        handler.respond(200, _session_page(record), "text/html; charset=utf-8")

    def _token(self, code: str, verifier: str) -> dict:
        # docs/04-token-endpoint.md
        body = urlencode(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "client_id": CLIENT_ID,
                "code_verifier": verifier,
            }
        ).encode()
        raw = f"{quote_plus(CLIENT_ID)}:{quote_plus(self.client_secret)}"
        basic = "Basic " + base64.b64encode(raw.encode()).decode()
        status, _headers, payload = call(
            self.token_endpoint,
            "POST",
            {
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": basic,
            },
            body,
        )
        document = json.loads(payload or b"{}")
        if status != 200:
            raise TokenRejected(document.get("error", f"HTTP {status}"))
        if document.get("token_type", "").lower() != "bearer":
            raise TokenRejected("token_type was not Bearer")
        if "id_token" not in document or "access_token" not in document:
            raise TokenRejected("token response missed id_token or access_token")
        return document

    def _id_token(self, token: str, access_token: str, record: dict) -> tuple[dict, str]:
        # docs/05-id-token.md and docs/06-jwks.md. Header rules before the signature.
        header = header_untrusted(token)
        ref.check_jose_header(header)
        key = self._key_for(header["kid"])
        claims = verify_rs256(key, token)
        ref.check_id_token_claims(
            claims,
            issuer=record["issuer"],
            client_id=CLIENT_ID,
            nonce=record["nonce"],
            now=int(time.time()),
            skew_seconds=60,
        )
        at_hash = claims.get("at_hash")
        if not isinstance(at_hash, str) or not eq(at_hash, ref.at_hash(access_token)):
            raise ref.IdTokenRejected("at_hash")
        return claims, header["kid"]

    def _key_for(self, kid: str, refetch: bool = True):
        found = [item["key"] for item in self.keys if item["kid"] == kid]
        if len(found) != 1 and refetch:
            self._fetch_jwks(fatal=False)
            return self._key_for(kid, refetch=False)
        if len(found) != 1:
            raise ref.IdTokenRejected("kid")
        return found[0]

    def _userinfo(self, access_token: str, sub: str) -> dict | None:
        # docs/08-userinfo.md. A mismatch discards the profile, not the login.
        status, headers, payload = call(
            self.userinfo_endpoint,
            "GET",
            {"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        )
        if status != 200:
            print(f"rp: userinfo HTTP {status}", flush=True)
            return None
        content_type = ""
        for name, value in headers:
            if name.lower() == "content-type":
                content_type = value
        if not content_type.startswith("application/json"):
            raise TokenRejected("UserInfo content-type was not application/json")
        claims = json.loads(payload)
        if claims.get("sub") != sub:
            print("rp: userinfo sub mismatch, profile discarded", flush=True)
            return None
        return claims


class TokenRejected(Exception):
    pass


def _query(path: str) -> dict[str, list[str]]:
    from urllib.parse import parse_qs

    return parse_qs(urlsplit(path).query, keep_blank_values=True)


def _page(message: str) -> bytes:
    return f"<!doctype html><p>{_esc(message)}</p>".encode()


def _session_page(record: dict) -> bytes:
    profile = record.get("profile") or {}
    rows = [
        ("iss", record["iss"]),
        ("sub", record["sub"]),
        ("aud", record["aud"]),
        ("name", profile.get("name", "")),
        ("email", profile.get("email", "")),
        ("email_verified", _bool(profile.get("email_verified"))),
    ]
    body = "".join(f"<dt>{_esc(k)}</dt><dd>{_esc(v)}</dd>" for k, v in rows)
    note = "ID token checked: signature, iss, aud, exp, iat, nonce, at_hash."
    if record.get("profile") is None:
        note += " UserInfo was discarded."
    return (
        "<!doctype html><title>signed in</title><h1>Signed in</h1><dl>"
        + body
        + f"</dl><p>{_esc(note)}</p>"
    ).encode()


def _bool(value: object) -> str:
    if value is True:
        return "true"
    if value is False:
        return "false"
    return ""


def _esc(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def main() -> None:
    issuer = env("OP_ISSUER")
    client_id = env("CLIENT_ID")
    if client_id != CLIENT_ID:
        raise SystemExit(f"CLIENT_ID must be {CLIENT_ID}")
    redirect = env("REDIRECT_URI")
    if redirect != REDIRECT_URI:
        raise SystemExit(f"REDIRECT_URI must be {REDIRECT_URI}")
    app = RP(issuer=issuer, client_secret=env("CLIENT_SECRET"))
    serve(app, HOST, PORT)


if __name__ == "__main__":
    main()
