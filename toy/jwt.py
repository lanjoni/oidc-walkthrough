"""JWT bytes for this toy.

docs/05-id-token.md is the claims. docs/06-jwks.md is the signature.
RS256 is RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518 section 3.3). The signing
input is the ASCII of base64url(header) || '.' || base64url(payload)
(RFC 7515 section 5.1), with no padding (RFC 7515 section 2).

S256 and at_hash are the functions in reference/pkce_and_at_hash.py so the
server cannot drift from the vectors that file checks.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers


def _load_reference():
    path = Path(__file__).resolve().parents[1] / "reference" / "pkce_and_at_hash.py"
    spec = importlib.util.spec_from_file_location("oidc_walkthrough_reference", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ref = _load_reference()
IdTokenRejected = ref.IdTokenRejected


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def new_rsa() -> tuple[rsa.RSAPrivateKey, str, dict]:
    """2048-bit key, kept by the caller in memory. kid is sha256 of JWK `n`."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()
    n = b64url(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big"))
    e = b64url(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big"))
    kid = b64url(hashlib.sha256(n.encode("ascii")).digest())
    jwk = {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": n, "e": e}
    return key, kid, jwk


def public_key_from_jwk(jwk: dict) -> rsa.RSAPublicKey:
    n = int.from_bytes(b64url_decode(jwk["n"]), "big")
    e = int.from_bytes(b64url_decode(jwk["e"]), "big")
    return RSAPublicNumbers(e, n).public_key()


def sign_jwt(key: rsa.RSAPrivateKey, kid: str, claims: dict) -> str:
    header = {"alg": "RS256", "kid": kid, "typ": "JWT"}
    signing_input = _signing_input(header, claims)
    signature = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return signing_input.decode("ascii") + "." + b64url(signature)


def header_untrusted(token: str) -> dict:
    """Decode the header only. The signature has not been checked yet."""
    header_b64, _payload_b64, _sig_b64 = _parts(token)
    header = json.loads(b64url_decode(header_b64))
    if not isinstance(header, dict):
        raise IdTokenRejected("header")
    return header


def verify_rs256(public_key: rsa.RSAPublicKey, token: str) -> dict:
    """Verify RS256 and return the claims. Call check_jose_header first."""
    header_b64, payload_b64, sig_b64 = _parts(token)
    signing_input = (header_b64 + "." + payload_b64).encode("ascii")
    try:
        public_key.verify(
            b64url_decode(sig_b64),
            signing_input,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except InvalidSignature as exc:
        raise IdTokenRejected("signature") from exc
    claims = json.loads(b64url_decode(payload_b64))
    if not isinstance(claims, dict):
        raise IdTokenRejected("claims")
    return claims


def _parts(token: str) -> tuple[str, str, str]:
    parts = token.split(".")
    if len(parts) != 3 or any(part == "" for part in parts):
        raise IdTokenRejected("serialization")
    return parts[0], parts[1], parts[2]


def _signing_input(header: dict, claims: dict) -> bytes:
    head = b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload = b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    return f"{head}.{payload}".encode("ascii")
