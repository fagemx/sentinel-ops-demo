"""Tests for production scrypt login, logout revocation, OIDC SSO, embedder wiring, and Docling CLI."""
from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient

from scripts.ingest_runbooks import ingest_paths
from sentinel_ops.adapters.embeddings import HttpEmbeddingProvider, MultilingualHashSemanticEmbedder
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.api.app import create_app
from sentinel_ops.api.container import build_embedding_provider
from sentinel_ops.domain.audit_crypto import format_utc_iso, utc_now
from sentinel_ops.domain.config import Settings
from sentinel_ops.domain.models import AuthContext, Role, UserAccount
from sentinel_ops.domain.password_crypto import hash_password, verify_password


def _prod_settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "app_env": "production",
        "storage_profile": "embedded",
        "llm_mode": "replay",
        "jwt_signing_key": "a" * 48,
        "csrf_secret_key": "b" * 48,
        "postgres_dsn": "postgresql+asyncpg://prod:StrongPass99!@db:5432/ops",
        "clickhouse_ingest_password": "StrongChIngestPassword99!",
        "clickhouse_ro_password": "StrongChRoPassword99!",
    }
    base.update(overrides)
    return Settings(**base)


def test_scrypt_password_hash_and_verify() -> None:
    encoded = hash_password("EnterprisePass!2026")
    assert encoded.startswith("scrypt$")
    assert verify_password("EnterprisePass!2026", encoded) is True
    assert verify_password("WrongPassword!2026", encoded) is False
    assert verify_password("EnterprisePass!2026", "malformed-hash") is False


def test_production_password_login_and_logout_epoch_revocation() -> None:
    app = create_app(_prod_settings(), seed_on_startup=False)
    with TestClient(app, base_url="https://testserver") as client:
        # 1. Provider discovery advertises production mode (persona disabled)
        prov = client.get("/api/v1/auth/providers")
        assert prov.status_code == 200
        assert prov.json()["persona_enabled"] is False
        assert prov.json()["password_login_enabled"] is True

        # Demo persona endpoint remains hard-disabled in production
        assert client.post("/api/v1/auth/persona", json={"persona": "sec_admin"}).status_code == 403

        # 2. Seed an authorized production operator account directly in state store
        import asyncio

        container = app.state.container
        account = UserAccount(
            user_id="usr-alice-01",
            tenant_id="tenant_alpha",
            username="alice",
            password_hash=hash_password("StrongOperator!2026"),
            roles=frozenset({Role.L1_OPS, Role.SEC_ADMIN}),
            active=True,
            created_at_iso=format_utc_iso(utc_now()),
        )
        asyncio.run(container.state_store.upsert_user(account))

        # 3. Wrong password & unknown user both fail closed with 401
        assert (
            client.post("/api/v1/auth/login", json={"username": "alice", "password": "WrongPassword99!"}).status_code
            == 401
        )
        assert (
            client.post("/api/v1/auth/login", json={"username": "nobody", "password": "StrongOperator!2026"}).status_code
            == 401
        )

        # 4. Valid login returns Bearer JWT + CSRF + HttpOnly cookie
        login = client.post(
            "/api/v1/auth/login",
            json={"username": "alice", "password": "StrongOperator!2026"},
        )
        assert login.status_code == 200
        tok = login.json()["access_token"]
        csrf = login.json()["csrf_token"]
        assert login.json()["user"]["user_id"] == "usr-alice-01"
        assert "sec_admin" in login.json()["user"]["roles"]

        # Bearer token works on /auth/me
        me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok}"})
        assert me.status_code == 200

        # 5. Logout revokes session_epoch -> previous Bearer token immediately rejected with 401!
        logout = client.post(
            "/api/v1/auth/logout",
            headers={"Origin": "http://localhost:5173", "X-CSRF-Token": csrf},
        )
        assert logout.status_code == 200
        assert logout.json()["logged_out"] is True

        me_after = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok}"})
        assert me_after.status_code == 401


def test_oidc_sso_authorization_code_flow_and_state_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_get(self: httpx.AsyncClient, url: str, **kwargs: Any) -> httpx.Response:
        if url.endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                request=httpx.Request("GET", url),
                json={
                    "authorization_endpoint": "https://idp.corp.local/auth",
                    "token_endpoint": "https://idp.corp.local/token",
                    "userinfo_endpoint": "https://idp.corp.local/userinfo",
                },
            )
        if url == "https://idp.corp.local/userinfo":
            return httpx.Response(
                200,
                request=httpx.Request("GET", url),
                json={
                    "sub": "sso-user-77",
                    "preferred_username": "bob.sec",
                    "groups": ["sentinel-sec-admin"],
                    "tenant_id": "tenant_alpha",
                },
            )
        return httpx.Response(404, request=httpx.Request("GET", url))

    async def fake_post(self: httpx.AsyncClient, url: str, **kwargs: Any) -> httpx.Response:
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={"access_token": "idp-access-token-xyz"},
        )

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)
    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)

    settings = _prod_settings(
        oidc_issuer_url="https://idp.corp.local",
        oidc_client_id="sentinel-web",
        oidc_client_secret="SuperSecretOidcClientKey99!",
    )
    app = create_app(settings, seed_on_startup=False)
    with TestClient(app, base_url="https://testserver") as client:
        assert client.get("/api/v1/auth/providers").json()["oidc_enabled"] is True

        # Start OIDC login -> redirects to IdP and sets HttpOnly state cookie
        r_start = client.get("/api/v1/auth/oidc/login", follow_redirects=False)
        assert r_start.status_code == 302
        loc = r_start.headers["location"]
        assert loc.startswith("https://idp.corp.local/auth?")
        state = parse_qs(urlparse(loc).query)["state"][0]

        # Tampered state MUST fail with 401
        r_bad = client.get(
            "/api/v1/auth/oidc/callback",
            params={"code": "authcode123", "state": "forged-state-value"},
            follow_redirects=False,
        )
        assert r_bad.status_code == 401

        # Valid callback exchanges code, maps group -> sec_admin, sets session cookie
        r_cb = client.get(
            "/api/v1/auth/oidc/callback",
            params={"code": "authcode123", "state": state},
            follow_redirects=False,
        )
        assert r_cb.status_code == 302
        assert r_cb.headers["location"] == "/"

        me = client.get("/api/v1/auth/me")
        assert me.status_code == 200
        assert me.json()["user"]["user_id"] == "bob.sec"
        assert "sec_admin" in me.json()["user"]["roles"]


def test_embedding_provider_factory_switches_between_local_and_http_bge_m3() -> None:
    default_emb = build_embedding_provider(Settings())
    assert isinstance(default_emb, MultilingualHashSemanticEmbedder)

    http_emb = build_embedding_provider(
        Settings(
            embedding_provider="http_bge_m3",
            embedding_base_url="http://127.0.0.1:11434/v1",
            embedding_model="BAAI/bge-m3",
            embedding_dimensions=1024,
        )
    )
    assert isinstance(http_emb, HttpEmbeddingProvider)
    assert http_emb.dimensions == 1024


@pytest.mark.asyncio
async def test_docling_runbook_cli_preserves_cross_page_tables_and_enforces_rbac(tmp_path: Path) -> None:
    md_file = tmp_path / "fortigate_playbook.md"
    md_file.write_text(
        "# FortiGate Emergency Playbook\n\n"
        "| Error Code | Action | Owner |\n"
        "| :--- | :--- | :--- |\n"
        "| FG-ERR-7001 | Throttle ingress | l1_ops |\n"
        "<!-- page-break -->\n"
        "| FG-ERR-7099 | Isolate BGP peer immediately | sec_admin |\n",
        encoding="utf-8",
    )
    db_path = tmp_path / "runbook_cli.sqlite3"
    count, hits = await ingest_paths(
        [md_file],
        profile="embedded",
        tenant_id="tenant_alpha",
        language="en",
        allowed_roles=frozenset({Role.SEC_ADMIN}),
        confidential_on_prem_only=True,
        sqlite_path=db_path,
        verify_query="FG-ERR-7099",
    )
    assert count >= 2
    assert len(hits) >= 1

    store = SQLiteStateAndKnowledgeStore(str(db_path))
    try:
        sec = AuthContext(user_id="s1", tenant_id="tenant_alpha", roles=frozenset({Role.SEC_ADMIN}))
        l1 = AuthContext(user_id="l1", tenant_id="tenant_alpha", roles=frozenset({Role.L1_OPS}))
        sec_hits = await store.search_runbooks(sec, query="FG-ERR-7099", error_code_filter="FG-ERR-7099")
        assert len(sec_hits) >= 1
        assert "FG-ERR-7099" in sec_hits[0].content
        assert sec_hits[0].table_header is not None
        assert "| Error Code | Action | Owner |" in sec_hits[0].content

        # L1_ops MUST see 0 chunks (ACL pre-filtering zero-leak!)
        l1_hits = await store.search_runbooks(l1, query="FG-ERR-7099", error_code_filter="FG-ERR-7099")
        assert l1_hits == []
    finally:
        store.close()
