"""Zero-Trust Authentication, Channel Binding, and Session-Bound HMAC CSRF (RT-03, P0-5).

Rules enforced:
1. Channel Binding: If `Authorization: Bearer <token>` is present, Cookie is completely ignored.
2. Cookie Auth CSRF: Every non-GET/HEAD/OPTIONS request authenticated via Cookie MUST pass:
   - `Origin` header strictly in `settings.allowed_origin_list`
   - `X-CSRF-Token` matching `HMAC-SHA256(csrf_secret_key, f"{user_id}:{session_id}")`
3. Session Epoch Revocation: Every request validates `token.session_epoch == state.get_session_epoch(...)`.
4. Production Fail-Closed: Persona-switching is disabled when `APP_ENV == "production"`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from typing import Any

from fastapi import Request

from sentinel_ops.domain.config import Settings
from sentinel_ops.domain.errors import AuthRequiredError, CsrfValidationError
from sentinel_ops.domain.models import AuthContext, Role
from sentinel_ops.ports.state_audit import StateAndAuditStore

SESSION_COOKIE_NAME = "sentinel_session"
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def create_access_token(
    auth: AuthContext,
    *,
    signing_key: str,
    ttl_seconds: int = 8 * 3600,
) -> str:
    """Mint an HS256 signed JWT carrying immutable tenant, roles, session_id, and session_epoch."""
    now = int(time.time())
    session_id = auth.session_id or uuid.uuid4().hex
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": auth.user_id,
        "tenant_id": auth.tenant_id,
        "roles": auth.sorted_roles,
        "session_id": session_id,
        "session_epoch": auth.session_epoch,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    h_seg = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    p_seg = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{h_seg}.{p_seg}".encode("ascii")
    sig = hmac.new(signing_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_seg}.{p_seg}.{_b64url_encode(sig)}"


def decode_access_token(token: str, *, signing_key: str) -> AuthContext:
    """Verify HS256 signature and expiration, returning an immutable `AuthContext`."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise AuthRequiredError("Malformed authentication token.")
    h_seg, p_seg, sig_seg = parts
    try:
        header = json.loads(_b64url_decode(h_seg))
        if header.get("alg") != "HS256":
            raise AuthRequiredError("Unsupported token algorithm.")
        expected_sig = hmac.new(
            signing_key.encode("utf-8"),
            f"{h_seg}.{p_seg}".encode("ascii"),
            hashlib.sha256,
        ).digest()
        provided_sig = _b64url_decode(sig_seg)
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise AuthRequiredError("Invalid authentication token signature.")
        payload: dict[str, Any] = json.loads(_b64url_decode(p_seg))
    except AuthRequiredError:
        raise
    except Exception as exc:
        raise AuthRequiredError("Unable to decode authentication token.") from exc

    exp = payload.get("exp")
    if not isinstance(exp, int) or int(time.time()) > exp:
        raise AuthRequiredError("Authentication token has expired.")

    try:
        roles = frozenset(Role(r) for r in payload["roles"])
        return AuthContext(
            user_id=str(payload["sub"]),
            tenant_id=str(payload["tenant_id"]),
            roles=roles,
            session_epoch=int(payload["session_epoch"]),
            session_id=str(payload.get("session_id") or ""),
        )
    except Exception as exc:
        raise AuthRequiredError("Authentication token claims are invalid.") from exc


def compute_csrf_token(auth: AuthContext, *, csrf_secret_key: str) -> str:
    """Compute session-bound HMAC-SHA256 CSRF token for `(user_id, session_id)` (RT-03)."""
    msg = f"{auth.tenant_id}:{auth.user_id}:{auth.session_id}".encode()
    return hmac.new(csrf_secret_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_cookie_csrf(request: Request, auth: AuthContext, settings: Settings) -> None:
    """Enforce Origin allowlist + session-bound X-CSRF-Token on all Cookie mutating requests."""
    if request.method.upper() in _SAFE_METHODS:
        return

    origin = (request.headers.get("origin") or "").strip()
    if not origin or origin not in settings.allowed_origin_list:
        raise CsrfValidationError(
            "CSRF validation failed: missing or unauthorized Origin header for Cookie-authenticated request."
        )

    provided = (request.headers.get("x-csrf-token") or "").strip()
    expected = compute_csrf_token(auth, csrf_secret_key=settings.csrf_secret_key)
    if not provided or not hmac.compare_digest(provided, expected):
        raise CsrfValidationError("CSRF validation failed: invalid or missing X-CSRF-Token.")


async def authenticate_request(
    request: Request,
    *,
    settings: Settings,
    state_store: StateAndAuditStore,
) -> tuple[AuthContext, str]:
    """Resolve `AuthContext` enforcing channel separation, session_epoch, and Cookie CSRF.

    Returns `(auth, auth_channel)` where `auth_channel` is `"bearer"` or `"cookie"`.
    """
    auth_header = (request.headers.get("authorization") or "").strip()
    if auth_header:
        if not auth_header.lower().startswith("bearer "):
            raise AuthRequiredError("Authorization header must use Bearer scheme.")
        token = auth_header[7:].strip()
        auth = decode_access_token(token, signing_key=settings.jwt_signing_key)
        channel = "bearer"
    else:
        cookie_token = (request.cookies.get(SESSION_COOKIE_NAME) or "").strip()
        if not cookie_token:
            raise AuthRequiredError("Authentication required: provide Bearer token or session cookie.")
        auth = decode_access_token(cookie_token, signing_key=settings.jwt_signing_key)
        channel = "cookie"
        verify_cookie_csrf(request, auth, settings)

    # RT-03: Re-check session_epoch against authoritative server state
    live_epoch = await state_store.get_session_epoch(auth.tenant_id, auth.user_id)
    if auth.session_epoch != live_epoch:
        raise AuthRequiredError("Session has been revoked or superseded; please sign in again.")

    return auth, channel
