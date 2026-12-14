"""API security, channel-binding, universal Cookie CSRF, fail-closed prod, and sanitized-500 tests."""
from __future__ import annotations

import io

import httpx
import pytest
from PIL import Image

from sentinel_ops.api.app import create_app
from sentinel_ops.api.auth import SESSION_COOKIE_NAME
from sentinel_ops.domain.config import Settings
from sentinel_ops.domain.errors import ValidationFailedError


def _make_valid_png_bytes() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (16, 16), color=(12, 120, 200)).save(buf, format="PNG")
    return buf.getvalue()


@pytest.mark.asyncio
async def test_health_probes_cache_control_and_auth_required() -> None:
    app = create_app(Settings(app_env="test", storage_profile="embedded", llm_mode="replay"))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            live = await client.get("/health/live")
            assert live.status_code == 200
            assert live.json() == {"status": "live"}
            assert "x-trace-id" in live.headers

            ready = await client.get("/health/ready")
            assert ready.status_code == 200
            assert ready.json()["status"] == "ready"

            # Unauthenticated /api/v1/* must return 401 AUTH_REQUIRED + Cache-Control: no-store
            unauth = await client.get("/api/v1/incidents")
            assert unauth.status_code == 401
            assert unauth.json()["error"]["code"] == "AUTH_REQUIRED"
            assert unauth.headers.get("cache-control") == "no-store"


@pytest.mark.asyncio
async def test_csrf_enforced_on_all_cookie_post_endpoints_and_channel_binding() -> None:
    """RT-03: Every Cookie-authenticated POST endpoint enforces Origin + session-bound HMAC X-CSRF-Token."""
    app = create_app(Settings(app_env="test", storage_profile="embedded", llm_mode="replay"))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. Login as sec_admin via Cookie
            login = await client.post("/api/v1/auth/persona", json={"persona": "sec_admin"})
            assert login.status_code == 200
            csrf_token = login.json()["csrf_token"]
            assert SESSION_COOKIE_NAME in client.cookies

            valid_origin = {"Origin": "http://localhost:5173"}
            bad_origin = {"Origin": "https://evil.attacker.example", "X-CSRF-Token": csrf_token}
            valid_csrf = {"Origin": "http://localhost:5173", "X-CSRF-Token": csrf_token}

            # Every Cookie-authenticated POST endpoint MUST reject missing CSRF, wrong CSRF, and wrong Origin
            post_cases = [
                ("/api/v1/copilot/investigate", {"question": "查 bastion-gw-01"}, {}),
                ("/api/v1/proposals/PROP-FAKE/approve", {}, {"Idempotency-Key": "idem-csrf-1"}),
                ("/api/v1/proposals/PROP-FAKE/reject", {"decision_reason": "test"}, {"Idempotency-Key": "idem-csrf-2"}),
                ("/api/v1/proposals/PROP-FAKE/rollback", {}, {"Idempotency-Key": "idem-csrf-3"}),
                ("/api/v1/system/mode", {"llm_mode": "replay"}, {}),
                ("/api/v1/auth/revoke", {}, {}),
            ]
            for path, payload, extra_hdr in post_cases:
                r_no_csrf = await client.post(path, json=payload, headers={**valid_origin, **extra_hdr})
                assert r_no_csrf.status_code == 403, f"Expected 403 without CSRF on {path}"
                assert r_no_csrf.json()["error"]["code"] == "CSRF_VALIDATION_FAILED"

                r_bad_csrf = await client.post(
                    path,
                    json=payload,
                    headers={**valid_origin, "X-CSRF-Token": "0" * 64, **extra_hdr},
                )
                assert r_bad_csrf.status_code == 403
                assert r_bad_csrf.json()["error"]["code"] == "CSRF_VALIDATION_FAILED"

                r_bad_origin = await client.post(path, json=payload, headers={**bad_origin, **extra_hdr})
                assert r_bad_origin.status_code == 403
                assert r_bad_origin.json()["error"]["code"] == "CSRF_VALIDATION_FAILED"

            # Attachment upload via Cookie without CSRF MUST also fail 403
            png = _make_valid_png_bytes()
            r_att_no_csrf = await client.post(
                "/api/v1/copilot/attachments",
                files={"file": ("shot.png", png, "image/png")},
                headers=valid_origin,
            )
            assert r_att_no_csrf.status_code == 403
            assert r_att_no_csrf.json()["error"]["code"] == "CSRF_VALIDATION_FAILED"

            # With valid Origin + HMAC X-CSRF-Token, Cookie POST succeeds!
            r_mode_ok = await client.post(
                "/api/v1/system/mode", json={"llm_mode": "replay"}, headers=valid_csrf
            )
            assert r_mode_ok.status_code == 200
            assert r_mode_ok.headers.get("cache-control") == "no-store"

            # 2. Channel Binding: Bearer token overrides & completely ignores sec_admin Cookie!
            l1_login = await client.post("/api/v1/auth/persona", json={"persona": "l1_ops"})
            l1_bearer = l1_login.json()["access_token"]
            # Restore sec_admin cookie in cookie jar, then send L1 Bearer header
            await client.post("/api/v1/auth/persona", json={"persona": "sec_admin"})
            me = await client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {l1_bearer}"},
            )
            assert me.status_code == 200
            assert me.json()["user"]["roles"] == ["l1_ops"]


@pytest.mark.asyncio
async def test_session_revoke_invalidates_token_immediately() -> None:
    app = create_app(Settings(app_env="test", storage_profile="embedded", llm_mode="replay"))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            login = await client.post("/api/v1/auth/persona", json={"persona": "l1_ops"})
            bearer = {"Authorization": f"Bearer {login.json()['access_token']}"}

            ok_before = await client.get("/api/v1/auth/me", headers=bearer)
            assert ok_before.status_code == 200

            rev = await client.post("/api/v1/auth/revoke", headers=bearer)
            assert rev.status_code == 200
            assert rev.json()["revoked"] is True

            rejected_after = await client.get("/api/v1/auth/me", headers=bearer)
            assert rejected_after.status_code == 401
            assert rejected_after.json()["error"]["code"] == "AUTH_REQUIRED"


@pytest.mark.asyncio
async def test_production_mode_disables_persona_switch_and_fails_closed() -> None:
    # Default dev secrets in APP_ENV=production MUST fail closed at startup
    with pytest.raises(ValidationFailedError):
        create_app(Settings(app_env="production", storage_profile="embedded"))

    prod_settings = Settings(
        app_env="production",
        storage_profile="embedded",
        jwt_signing_key="P" * 40,
        csrf_secret_key="C" * 40,
        postgres_dsn="postgresql+asyncpg://sentinel:StrongProd991!@db:5432/sentinel_ops",
        clickhouse_ingest_password="StrongIngest992!",
        clickhouse_ro_password="StrongReadOnly993!",
        llm_mode="replay",
    )
    app = create_app(prod_settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.post("/api/v1/auth/persona", json={"persona": "sec_admin"})
            assert resp.status_code == 403
            assert resp.json()["error"]["code"] == "INSUFFICIENT_ROLE"


@pytest.mark.asyncio
async def test_sanitized_500_never_leaks_internal_exception_or_sql() -> None:
    """P4-1: Unhandled exceptions return generic INTERNAL_ERROR + trace_id with zero raw SQL/stack leakage."""
    app = create_app(Settings(app_env="test", storage_profile="embedded", llm_mode="replay"))

    @app.get("/api/v1/_internal_boom_test")
    async def boom() -> dict[str, str]:
        raise RuntimeError("FATAL SQL: SELECT password FROM users WHERE secret='DO_NOT_LEAK_ME'")

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.get("/api/v1/_internal_boom_test")
            assert resp.status_code == 500
            body = resp.json()
            assert body["error"]["code"] == "INTERNAL_ERROR"
            assert body["error"]["trace_id"].startswith("tr-")
            raw_text = resp.text
            assert "DO_NOT_LEAK_ME" not in raw_text
            assert "SELECT password" not in raw_text
            assert "RuntimeError" not in raw_text
            assert resp.headers.get("cache-control") == "no-store"
