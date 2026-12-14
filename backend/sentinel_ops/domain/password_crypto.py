"""Salted scrypt password hashing and HMAC-signed OIDC state helpers (stdlib only).

Uses Python's built-in `hashlib.scrypt` (memory-hard KDF) and constant-time
`hmac.compare_digest` with zero third-party crypto dependencies.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_DUMMY_SALT = b"sentinel-ops-timing-pad-01"


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password with a random 16-byte salt using scrypt."""
    if len(plain_password) < 8 or len(plain_password) > 128:
        raise ValueError("Password length must be between 8 and 128 characters.")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        plain_password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${dk.hex()}"


def verify_password(plain_password: str, encoded_hash: str) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    if not plain_password or not encoded_hash:
        return False
    parts = encoded_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
        derived = hashlib.scrypt(
            plain_password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(derived, expected)


def run_dummy_password_check(plain_password: str) -> None:
    """Constant-time timing equalizer executed when a username does not exist."""
    hashlib.scrypt(
        (plain_password or "x").encode("utf-8"),
        salt=_DUMMY_SALT,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )


def create_oidc_state(secret_key: str, *, ttl_seconds: int = 600) -> str:
    """Create an HMAC-signed, time-bounded OIDC state nonce."""
    nonce = secrets.token_hex(16)
    exp = int(time.time()) + ttl_seconds
    payload = f"{nonce}.{exp}"
    sig = hmac.new(secret_key.encode("utf-8"), payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_oidc_state(state: str, secret_key: str) -> bool:
    """Verify an HMAC-signed OIDC state token and ensure it has not expired."""
    parts = state.strip().split(".")
    if len(parts) != 3:
        return False
    nonce, exp_str, sig = parts
    if not nonce or not exp_str.isdigit():
        return False
    if int(time.time()) > int(exp_str):
        return False
    expected = hmac.new(
        secret_key.encode("utf-8"),
        f"{nonce}.{exp_str}".encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(sig, expected)
