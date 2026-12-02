#!/usr/bin/env python3
"""Illustrative reference for the byte-level constructions in this walkthrough.

Not a relying party and not an OpenID Provider. No network, no keys, no
secrets. Python standard library only.

  s256_code_challenge   RFC 7636 section 4.2, transformation "S256"
  at_hash               OpenID Connect Core 1.0 section 3.1.3.6
                        (the hash steps are in section 3.2.2.9)
  check_jose_header     header rules this implementation actually enforces
  check_id_token_claims Core section 3.1.3.7 comparisons that need no key

Signature verification is specified in docs/06-jwks.md and is intentionally
not implemented here. A claims check without a signature check accepts forged
JSON. Do not build an RP out of this file.

Run: python reference/pkce_and_at_hash.py
"""

from __future__ import annotations

import base64
import hashlib
import hmac


class IdTokenRejected(Exception):
    """The ID token failed a check. `check` names which one."""

    def __init__(self, check: str) -> None:
        super().__init__(check)
        self.check = check


def _b64url(data: bytes) -> str:
    """base64url without padding, as required by RFC 7515 section 2."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def s256_code_challenge(code_verifier: str) -> str:
    """BASE64URL-ENCODE(SHA256(ASCII(code_verifier))). RFC 7636 section 4.2.

    `code_verifier` is 43 to 128 unreserved characters. This function does not
    generate one; the RP does, from 32 CSPRNG octets, per RFC 7636 section 4.1.
    """
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return _b64url(digest)


def at_hash(access_token: str, *, alg: str = "RS256") -> str:
    """Left-most half of the hash of the access token's ASCII octets.

    Core section 3.1.3.6. The hash function is the one paired with the ID
    token's JWS `alg` (JWA). This toy only signs with RS256, whose hash is
    SHA-256, so the left half is 16 octets. The result is base64url without
    padding.
    """
    if alg != "RS256":
        raise ValueError(f"this reference only implements RS256, not {alg}")
    digest = hashlib.sha256(access_token.encode("ascii")).digest()
    return _b64url(digest[: len(digest) // 2])


def _eq(left: str, right: str) -> bool:
    if len(left) != len(right):
        return False
    return hmac.compare_digest(left, right)


def check_jose_header(header: dict) -> None:
    """Header rules for this implementation. See docs/06-jwks.md.

    Core section 2 says ID tokens SHOULD NOT carry `jku`, `jwk`, `x5u`, or
    `x5c`. This implementation rejects a header that carries them, so a
    library cannot be pointed at a key supplied inside the token. `crit` is
    rejected because this implementation understands no extension (RFC 7515).
    """
    alg = header.get("alg")
    if alg != "RS256":
        raise IdTokenRejected("alg")
    kid = header.get("kid")
    if not isinstance(kid, str) or kid == "":
        raise IdTokenRejected("kid")
    typ = header.get("typ")
    if typ is not None and typ != "JWT":
        raise IdTokenRejected("typ")
    if any(name in header for name in ("jku", "jwk", "x5u", "x5c", "crit")):
        raise IdTokenRejected("header-parameter")


def check_id_token_claims(
    claims: dict,
    *,
    issuer: str,
    client_id: str,
    nonce: str,
    now: int,
    skew_seconds: int = 60,
) -> str:
    """Compare claims to the values this RP stored for the transaction.

    Returns `sub` when every check passes.

    `issuer` is the issuer identifier the RP already accepted from discovery
    (Discovery section 4.3), not a value read out of an unverified token and
    then used to choose keys. `nonce` is the value stored in this browser
    session. `now` is Unix seconds. `skew_seconds` is this implementation's
    clock leeway; Core section 2 allows a small leeway on `exp`, usually no
    more than a few minutes.

    This does not check `at_hash`, the signature, or `auth_time`.
    """
    iss = claims.get("iss")
    if not isinstance(iss, str) or not _eq(iss, issuer):
        raise IdTokenRejected("iss")

    aud = claims.get("aud")
    if isinstance(aud, str):
        audiences = [aud]
    elif isinstance(aud, list) and aud and all(isinstance(item, str) for item in aud):
        audiences = aud
    else:
        raise IdTokenRejected("aud")
    if not any(_eq(item, client_id) for item in audiences):
        raise IdTokenRejected("aud")
    # This client trusts no extra audience. Core 3.1.3.7 step 3.
    if any(not _eq(item, client_id) for item in audiences):
        raise IdTokenRejected("aud")

    azp = claims.get("azp")
    if azp is not None and (not isinstance(azp, str) or not _eq(azp, client_id)):
        raise IdTokenRejected("azp")

    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool):
        raise IdTokenRejected("exp")
    if now >= exp + skew_seconds:
        raise IdTokenRejected("exp")

    iat = claims.get("iat")
    if not isinstance(iat, (int, float)) or isinstance(iat, bool):
        raise IdTokenRejected("iat")
    if iat > now + skew_seconds:
        raise IdTokenRejected("iat")

    token_nonce = claims.get("nonce")
    if not isinstance(token_nonce, str) or not _eq(token_nonce, nonce):
        raise IdTokenRejected("nonce")

    sub = claims.get("sub")
    if not isinstance(sub, str) or not 1 <= len(sub) <= 255 or not sub.isascii():
        raise IdTokenRejected("sub")
    return sub


def _expect_reject(fn, check: str) -> None:
    try:
        fn()
    except IdTokenRejected as exc:
        if exc.check != check:
            raise SystemExit(f"expected {check}, got {exc.check}")
        return
    raise SystemExit(f"expected {check} to reject")


def main() -> None:
    # RFC 7636 appendix B.
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    got = s256_code_challenge(verifier)
    if got != expected:
        raise SystemExit(f"PKCE vector failed: {got}")

    # Access token string from the non-normative token response in
    # Core section 3.1.3.3. The hash below is computed, not copied.
    token = "SlAV32hkKG"
    hashed = at_hash(token)
    if hashed != "rXH7QWVTZnXYCou_6Vdpfg":
        raise SystemExit(f"at_hash vector failed: {hashed}")
    if len(hashed) != 22:
        raise SystemExit("at_hash should be 22 base64url characters with no padding")

    good = {
        "iss": "https://op.example",
        "sub": "248289761001",
        "aud": "walkthrough-rp",
        "exp": 1_700_000_600,
        "iat": 1_700_000_000,
        "nonce": "nonce-value",
    }
    sub = check_id_token_claims(
        good,
        issuer="https://op.example",
        client_id="walkthrough-rp",
        nonce="nonce-value",
        now=1_700_000_100,
    )
    if sub != "248289761001":
        raise SystemExit("sub was not returned")

    check_id_token_claims(
        {**good, "aud": ["walkthrough-rp"]},
        issuer="https://op.example",
        client_id="walkthrough-rp",
        nonce="nonce-value",
        now=1_700_000_100,
    )
    check_jose_header({"alg": "RS256", "kid": "walkthrough-1", "typ": "JWT"})

    _expect_reject(
        lambda: check_id_token_claims(
            {**good, "iss": "https://attacker.example"},
            issuer="https://op.example",
            client_id="walkthrough-rp",
            nonce="nonce-value",
            now=1_700_000_100,
        ),
        "iss",
    )
    _expect_reject(
        lambda: check_id_token_claims(
            {**good, "aud": ["walkthrough-rp", "other-client"]},
            issuer="https://op.example",
            client_id="walkthrough-rp",
            nonce="nonce-value",
            now=1_700_000_100,
        ),
        "aud",
    )
    _expect_reject(
        lambda: check_id_token_claims(
            good,
            issuer="https://op.example",
            client_id="walkthrough-rp",
            nonce="nonce-value",
            now=1_700_000_600 + 60,
        ),
        "exp",
    )
    _expect_reject(
        lambda: check_id_token_claims(
            {**good, "nonce": "other"},
            issuer="https://op.example",
            client_id="walkthrough-rp",
            nonce="nonce-value",
            now=1_700_000_100,
        ),
        "nonce",
    )
    _expect_reject(lambda: check_jose_header({"alg": "none", "kid": "walkthrough-1"}), "alg")
    _expect_reject(
        lambda: check_jose_header(
            {"alg": "RS256", "kid": "walkthrough-1", "jku": "https://attacker.example/jwks"}
        ),
        "header-parameter",
    )
    print("ok")
    print(f"code_challenge {got}")
    print(f"at_hash({token!r}) {hashed}")


if __name__ == "__main__":
    main()
