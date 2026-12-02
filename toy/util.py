"""Small shared helpers. Not protocol."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets


def env(name: str) -> str:
    value = os.environ.get(name, "")
    if value == "":
        raise SystemExit(f"{name} is required and empty")
    return value


def random_token() -> str:
    """32 CSPRNG octets, base64url, no padding. 43 unreserved characters."""
    return secrets.token_urlsafe(32)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def eq(left: str, right: str) -> bool:
    if len(left) != len(right):
        return False
    return hmac.compare_digest(left, right)
