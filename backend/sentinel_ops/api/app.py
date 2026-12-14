"""FastAPI production API for SentinelOps Console & Sidecar Copilot.

Implements all canonical REST and SSE endpoints in docs/CONTRACTS_API_AND_TOOLS.md:
- `/health/live`, `/health/ready`
- Global `X-Trace-Id`, `Cache-Control: no-store` on `/api/v1/*`, sanitized 500 handler
- Channel-separated Bearer / Cookie auth + universal Origin & HMAC X-CSRF-Token (RT-03)
- Entry-point SSE admission control returning 429 before touching DBs (RT-08)
- 5MB + Magic Bytes + 4096x4096/12M-pixel upload guard + owner/tenant gated preview (RT-04)
- ACID approve / reject / rollback with Step-0 Idempotency-Key & anti-Lost-Update fencing
"""
from __future__ import annotations

import asyncio
import base64
import hmac
import json
import logging
import re
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlencode

import httpx
from fastapi import Depends, FastAPI, File, Header, Query, Request, Response, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.background import BackgroundTask

from sentinel_ops.api.auth import (
    SESSION_COOKIE_NAME,
    authenticate_request,
    compute_csrf_token,
    create_access_token,
)
from sentinel_ops.api.container import AppContainer
from sentinel_ops.api.uploads import read_bounded_upload, validate_and_strip_image_bytes
from sentinel_ops.domain.audit_crypto import compute_request_hash
from sentinel_ops.domain.config import Settings
from sentinel_ops.domain.errors import (
    AuthRequiredError,
    InsufficientRoleError,
    ResourceNotFoundError,
    SentinelOpsError,
    ValidationFailedError,
)
from sentinel_ops.domain.models import (
    AuthContext,
    IngestLogsRequest,
    IngestMetricsRequest,
    IngestNetFlowRequest,
    OutboxStatus,
    ProposalStatus,
    Role,
)
from sentinel_ops.domain.password_crypto import (
    create_oidc_state,
    run_dummy_password_check,
    verify_oidc_state,
    verify_password,
)
from sentinel_ops.services.model_gateway import LLMMode
from sentinel_ops.services.orchestrator import InvestigationRequest

logger = logging.getLogger("sentinel_ops.api")
_TRACE_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{8,64}$")


class PersonaSwitchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    persona: Literal["l1_ops", "sec_admin"] = "l1_ops"
    tenant_id: Literal["tenant_alpha", "tenant_beta"] = "tenant_alpha"


class PasswordLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)


class ModeSwitchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    llm_mode: LLMMode


class ProposalDecisionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision_reason: str = Field(default="Reviewed via SentinelOps Console", min_length=2, max_length=300)


class RejectProposalBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision_reason: str = Field(min_length=2, max_length=300)


def _format_sse(event: str, payload: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"


def _error_payload(code: str, message: str, trace_id: str) -> dict[str, Any]:
    return {"error": {"code": code, "message": message, "trace_id": trace_id}}


def create_app(
    settings: Settings | None = None,
    *,
    seed_on_startup: bool = True,
    papercuts_path: Path | None = None,
    eval_report_path: Path | None = None,
) -> FastAPI:
    cfg = settings or Settings()
    container = AppContainer(
        cfg,
        seed_on_startup=seed_on_startup,
        papercuts_path=papercuts_path,
        eval_report_path=eval_report_path,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await container.startup()
        try:
            yield
        finally:
            await container.shutdown()

    app = FastAPI(
        title="SentinelOps API",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.container = container

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.allowed_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-CSRF-Token", "X-Trace-Id"],
        expose_headers=["X-Trace-Id"],
    )

    # Global middleware: attach X-Trace-Id & enforce Cache-Control: no-store on /api/v1/* (RT-03)
    @app.middleware("http")
    async def trace_and_cache_middleware(request: Request, call_next: Any) -> Response:
        incoming_tid = (request.headers.get("x-trace-id") or "").strip()
        trace_id = incoming_tid if _TRACE_ID_RE.match(incoming_tid) else f"tr-{uuid.uuid4().hex[:16]}"
        request.state.trace_id = trace_id
        response: Response = await call_next(request)
        response.headers["X-Trace-Id"] = trace_id
        if request.url.path.startswith("/api/v1/"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
        return response

    # --- Global Sanitized Exception Handlers (P4-1: never leak raw stack traces / SQL!) ---
    @app.exception_handler(SentinelOpsError)
    async def handle_domain_error(request: Request, exc: SentinelOpsError) -> JSONResponse:
        trace_id = getattr(request.state, "trace_id", f"tr-{uuid.uuid4().hex[:16]}")
        headers = {"X-Trace-Id": trace_id}
        if request.url.path.startswith("/api/v1/"):
            headers["Cache-Control"] = "no-store"
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(exc.code, exc.message, trace_id),
            headers=headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        trace_id = getattr(request.state, "trace_id", f"tr-{uuid.uuid4().hex[:16]}")
        first_err = exc.errors()[0] if exc.errors() else {}
        loc = ".".join(str(x) for x in first_err.get("loc", ()))
        msg = first_err.get("msg", "Request validation failed.")
        safe_msg = f"Invalid field '{loc}': {msg}" if loc else msg
        headers = {"X-Trace-Id": trace_id}
        if request.url.path.startswith("/api/v1/"):
            headers["Cache-Control"] = "no-store"
        return JSONResponse(
            status_code=422,
            content=_error_payload("VALIDATION_FAILED", safe_msg, trace_id),
            headers=headers,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        trace_id = getattr(request.state, "trace_id", f"tr-{uuid.uuid4().hex[:16]}")
        logger.exception("Unhandled error trace_id=%s path=%s", trace_id, request.url.path)
        headers = {"X-Trace-Id": trace_id}
        if request.url.path.startswith("/api/v1/"):
            headers["Cache-Control"] = "no-store"
        return JSONResponse(
            status_code=500,
            content=_error_payload(
                "INTERNAL_ERROR",
                "An unexpected internal error occurred. Reference the trace_id for support.",
                trace_id,
            ),
            headers=headers,
        )

    # --- Auth Dependency ---
    async def require_auth(request: Request) -> AuthContext:
        auth, _ = await authenticate_request(
            request,
            settings=container.settings,
            state_store=container.state_store,
        )
        return auth

    async def require_ingest_tenant(
        x_ingest_key: str | None = Header(default=None, alias="X-Ingest-Key"),
    ) -> str:
        """Zero-Trust machine ingestion key -> server-bound immutable tenant_id."""
        provided = (x_ingest_key or "").strip()
        if not provided:
            raise AuthRequiredError("Machine ingestion requires a valid X-Ingest-Key header.")
        for expected_key, tenant_id in container.settings.ingest_key_to_tenant.items():
            if hmac.compare_digest(provided, expected_key):
                return tenant_id
        raise AuthRequiredError("Invalid X-Ingest-Key credential.")

    # ------------------------------------------------------------------
    # 1. Health Probes
    # ------------------------------------------------------------------
    @app.get("/health/live")
    async def health_live() -> dict[str, str]:
        return {"status": "live"}

    @app.get("/health/ready")
    async def health_ready() -> Response:
        if container.draining:
            return JSONResponse(status_code=503, content={"status": "draining"})
        olap_ok, oltp_ok, kb_ok = await asyncio.gather(
            container.telemetry_store.ping(),
            container.state_store.ping(),
            container.knowledge_store.ping(),
        )
        ready = bool(olap_ok and oltp_ok and kb_ok)
        payload = {
            "status": "ready" if ready else "not_ready",
            "storage_profile": container.settings.storage_profile,
            "llm_mode": container.model_gateway.mode,
            "checks": {"olap": olap_ok, "oltp": oltp_ok, "knowledge": kb_ok},
        }
        return JSONResponse(status_code=200 if ready else 503, content=payload)

    @app.get("/metrics")
    async def prometheus_metrics() -> Response:
        """Prometheus exposition endpoint for LLMOps latency, tokens, tool calls, and gate rates."""
        body = container.metrics.render_prometheus(
            inflight_llm=container.model_gateway.inflight_count
        )
        return Response(content=body, media_type="text/plain; version=0.0.4; charset=utf-8")

    @app.get("/api/v1/observability/summary")
    async def observability_summary(auth: AuthContext = Depends(require_auth)) -> dict[str, Any]:
        """Authenticated JSON LLMOps observability summary for console / ops inspection."""
        snap = container.metrics.snapshot(inflight_llm=container.model_gateway.inflight_count)
        return {
            "storage_profile": container.settings.storage_profile,
            "llm_mode": container.model_gateway.get_mode(auth.tenant_id),
            "active_model_id": container.model_gateway.get_model_id(auth.tenant_id),
            "embedding_provider": container.settings.embedding_provider,
            "reranker_provider": container.settings.reranker_provider,
            **snap,
        }

    # ------------------------------------------------------------------
    # 2. Auth & System Mode Endpoints (Dev Persona + Production Login + OIDC SSO)
    # ------------------------------------------------------------------
    _OIDC_STATE_COOKIE = "sentinel_oidc_state"

    def _issue_session_response(auth: AuthContext, response: Response) -> dict[str, Any]:
        token = create_access_token(auth, signing_key=container.settings.jwt_signing_key)
        csrf_token = compute_csrf_token(auth, csrf_secret_key=container.settings.csrf_secret_key)
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            httponly=True,
            samesite="lax",
            secure=(container.settings.app_env == "production"),
            path="/",
        )
        return {
            "access_token": token,
            "csrf_token": csrf_token,
            "user": {
                "user_id": auth.user_id,
                "tenant_id": auth.tenant_id,
                "roles": auth.sorted_roles,
                "session_epoch": auth.session_epoch,
            },
        }

    @app.get("/api/v1/auth/providers")
    async def auth_providers() -> dict[str, Any]:
        """Public discovery of enabled authentication channels for the login UI."""
        return {
            "app_env": container.settings.app_env,
            "persona_enabled": container.settings.app_env != "production",
            "password_login_enabled": True,
            "oidc_enabled": container.settings.oidc_enabled,
        }

    @app.post("/api/v1/auth/login")
    async def password_login(
        body: PasswordLoginRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        """Production operator login using salted scrypt password verification."""
        account = await container.state_store.get_user_by_username(body.username)
        if account is None or not account.active:
            run_dummy_password_check(body.password)
            raise AuthRequiredError("Invalid username or password.")
        if not verify_password(body.password, account.password_hash):
            raise AuthRequiredError("Invalid username or password.")

        epoch = await container.state_store.get_session_epoch(account.tenant_id, account.user_id)
        auth = AuthContext(
            user_id=account.user_id,
            tenant_id=account.tenant_id,
            roles=account.roles,
            session_epoch=epoch,
            session_id=uuid.uuid4().hex,
        )
        trace_id = getattr(request.state, "trace_id", f"tr-{uuid.uuid4().hex[:16]}")
        await container.state_store.append_audit(
            auth,
            trace_id=trace_id,
            event_type="USER_LOGIN",
            target_id=account.user_id,
            payload_diff={"auth_method": "password", "username": account.username},
        )
        return _issue_session_response(auth, response)

    @app.post("/api/v1/auth/logout")
    async def logout_session(
        response: Response,
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        """Revoke active session epoch and clear session cookie."""
        new_epoch = await container.state_store.bump_session_epoch(auth.tenant_id, auth.user_id)
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return {"logged_out": True, "new_session_epoch": new_epoch}

    @app.get("/api/v1/auth/oidc/login")
    async def oidc_login() -> Response:
        """Initiate Enterprise OIDC Authorization Code flow (Keycloak / Entra ID / Okta)."""
        if not container.settings.oidc_enabled:
            raise ValidationFailedError("Enterprise OIDC SSO is not configured on this server.")
        issuer = container.settings.oidc_issuer_url.rstrip("/")
        auth_endpoint = f"{issuer}/protocol/openid-connect/auth"
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                disc = await client.get(f"{issuer}/.well-known/openid-configuration")
                if disc.status_code == 200:
                    data = disc.json()
                    if isinstance(data, dict) and data.get("authorization_endpoint"):
                        auth_endpoint = str(data["authorization_endpoint"])
        except httpx.HTTPError:
            pass
        state = create_oidc_state(container.settings.csrf_secret_key)
        params = urlencode(
            {
                "response_type": "code",
                "client_id": container.settings.oidc_client_id,
                "redirect_uri": container.settings.oidc_redirect_uri,
                "scope": "openid profile email groups",
                "state": state,
            }
        )
        redirect = RedirectResponse(url=f"{auth_endpoint}?{params}", status_code=302)
        redirect.set_cookie(
            key=_OIDC_STATE_COOKIE,
            value=state,
            httponly=True,
            samesite="lax",
            secure=(container.settings.app_env == "production"),
            max_age=600,
            path="/api/v1/auth/oidc",
        )
        return redirect

    @app.get("/api/v1/auth/oidc/callback")
    async def oidc_callback(
        request: Request,
        code: str = Query(min_length=2, max_length=2048),
        state: str = Query(min_length=8, max_length=512),
    ) -> Response:
        """Complete OIDC callback, map IdP groups -> RBAC roles, and mint SentinelOps session."""
        if not container.settings.oidc_enabled:
            raise ValidationFailedError("Enterprise OIDC SSO is not configured on this server.")
        cookie_state = (request.cookies.get(_OIDC_STATE_COOKIE) or "").strip()
        if (
            not cookie_state
            or not hmac.compare_digest(cookie_state, state)
            or not verify_oidc_state(state, container.settings.csrf_secret_key)
        ):
            raise AuthRequiredError("OIDC state validation failed; please retry sign-in.")

        issuer = container.settings.oidc_issuer_url.rstrip("/")
        token_endpoint = f"{issuer}/protocol/openid-connect/token"
        userinfo_endpoint = f"{issuer}/protocol/openid-connect/userinfo"
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                disc = await client.get(f"{issuer}/.well-known/openid-configuration")
                if disc.status_code == 200:
                    meta = disc.json()
                    if isinstance(meta, dict):
                        token_endpoint = str(meta.get("token_endpoint") or token_endpoint)
                        userinfo_endpoint = str(meta.get("userinfo_endpoint") or userinfo_endpoint)
                tok_resp = await client.post(
                    token_endpoint,
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": container.settings.oidc_redirect_uri,
                        "client_id": container.settings.oidc_client_id,
                        "client_secret": container.settings.oidc_client_secret,
                    },
                )
                if tok_resp.status_code >= 400:
                    raise AuthRequiredError("OIDC token exchange failed.")
                tok_data = tok_resp.json()
                access_tok = str(tok_data.get("access_token") or "")
                if not access_tok:
                    raise AuthRequiredError("OIDC provider did not return an access_token.")
                ui_resp = await client.get(
                    userinfo_endpoint,
                    headers={"Authorization": f"Bearer {access_tok}"},
                )
                if ui_resp.status_code >= 400:
                    raise AuthRequiredError("OIDC userinfo lookup failed.")
                claims = ui_resp.json()
        except AuthRequiredError:
            raise
        except (httpx.HTTPError, ValueError) as exc:
            raise AuthRequiredError("Unable to reach OIDC identity provider.") from exc

        sub = str(claims.get("preferred_username") or claims.get("email") or claims.get("sub") or "").strip()
        if not sub:
            raise AuthRequiredError("OIDC userinfo missing subject claim.")
        raw_groups = claims.get("groups") or claims.get("roles") or []
        groups = {str(g) for g in raw_groups} if isinstance(raw_groups, list) else set()
        roles = {Role.L1_OPS}
        if container.settings.oidc_admin_group in groups or "sec_admin" in groups:
            roles.add(Role.SEC_ADMIN)
        tenant_id = str(claims.get("tenant_id") or container.settings.oidc_default_tenant).strip()
        epoch = await container.state_store.get_session_epoch(tenant_id, sub)
        auth = AuthContext(
            user_id=sub[:128],
            tenant_id=tenant_id[:64],
            roles=frozenset(roles),
            session_epoch=epoch,
            session_id=uuid.uuid4().hex,
        )
        trace_id = getattr(request.state, "trace_id", f"tr-{uuid.uuid4().hex[:16]}")
        await container.state_store.append_audit(
            auth,
            trace_id=trace_id,
            event_type="USER_OIDC_LOGIN",
            target_id=auth.user_id,
            payload_diff={"auth_method": "oidc", "groups": sorted(groups)[:10]},
        )
        redirect = RedirectResponse(url="/", status_code=302)
        _issue_session_response(auth, redirect)
        redirect.delete_cookie(key=_OIDC_STATE_COOKIE, path="/api/v1/auth/oidc")
        return redirect

    @app.post("/api/v1/auth/persona")
    async def switch_persona(body: PersonaSwitchRequest, response: Response) -> dict[str, Any]:
        """Dev/Demo persona login endpoint — hard-disabled in APP_ENV=production (RT-03)."""
        if container.settings.app_env == "production":
            raise InsufficientRoleError("Demo persona switching is disabled in production mode.")

        if body.persona == "sec_admin":
            user_id = f"sec-lead-{body.tenant_id.split('_')[-1]}"
            roles = frozenset({Role.SEC_ADMIN, Role.L1_OPS})
        else:
            user_id = f"l1-duty-{body.tenant_id.split('_')[-1]}"
            roles = frozenset({Role.L1_OPS})

        epoch = await container.state_store.get_session_epoch(body.tenant_id, user_id)
        auth = AuthContext(
            user_id=user_id,
            tenant_id=body.tenant_id,
            roles=roles,
            session_epoch=epoch,
            session_id=uuid.uuid4().hex,
        )
        return _issue_session_response(auth, response)

    @app.get("/api/v1/auth/me")
    async def auth_me(auth: AuthContext = Depends(require_auth)) -> dict[str, Any]:
        csrf_token = compute_csrf_token(auth, csrf_secret_key=container.settings.csrf_secret_key)
        return {
            "user": {
                "user_id": auth.user_id,
                "tenant_id": auth.tenant_id,
                "roles": auth.sorted_roles,
                "session_epoch": auth.session_epoch,
            },
            "csrf_token": csrf_token,
        }

    @app.post("/api/v1/auth/revoke")
    async def revoke_session(auth: AuthContext = Depends(require_auth)) -> dict[str, Any]:
        new_epoch = await container.state_store.bump_session_epoch(auth.tenant_id, auth.user_id)
        return {"revoked": True, "new_session_epoch": new_epoch}

    @app.get("/api/v1/system/status")
    async def system_status(auth: AuthContext = Depends(require_auth)) -> dict[str, Any]:
        return {
            "app_env": container.settings.app_env,
            "storage_profile": container.settings.storage_profile,
            "llm_mode": container.model_gateway.get_mode(auth.tenant_id),
            "model_id": container.model_gateway.get_model_id(auth.tenant_id),
            "allow_cloud_egress": container.model_gateway.allow_cloud_egress,
            "inflight_sse": container.admission.global_inflight,
            "inflight_llm": container.model_gateway.inflight_count,
            "tenant_id": auth.tenant_id,
            "correlator_enabled": container.settings.correlator_enabled,
            "actuation_enabled": bool(container.settings.actuation_webhook_url.strip()),
        }

    @app.post("/api/v1/system/mode")
    async def switch_llm_mode(
        body: ModeSwitchRequest,
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        if container.settings.app_env == "production" and not auth.has_role(Role.SEC_ADMIN):
            raise InsufficientRoleError("Switching model mode in production requires sec_admin.")
        # AUD-03: Scope mode switches strictly to auth.tenant_id (zero cross-tenant pollution)
        container.model_gateway.set_mode(body.llm_mode, tenant_id=auth.tenant_id)
        return {
            "llm_mode": container.model_gateway.get_mode(auth.tenant_id),
            "model_id": container.model_gateway.get_model_id(auth.tenant_id),
            "allow_cloud_egress": container.model_gateway.allow_cloud_egress,
        }

    # ------------------------------------------------------------------
    # 3. Operations Console: Incidents, Telemetry Overview & Runbooks
    # ------------------------------------------------------------------
    @app.get("/api/v1/incidents")
    async def list_incidents(auth: AuthContext = Depends(require_auth)) -> dict[str, Any]:
        incidents = await container.state_store.list_incidents(auth)
        return {"incidents": [inc.model_dump() for inc in incidents]}

    @app.get("/api/v1/telemetry/overview")
    async def telemetry_overview(
        host_id: str | None = Query(default=None, pattern=r"^[a-zA-Z0-9._-]{1,64}$"),
        lookback_minutes: int = Query(default=180, ge=5, le=4320),
        limit: int = Query(default=50, ge=1, le=200),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        return await container.telemetry_store.get_overview_stats(
            auth,
            host_id=host_id,
            lookback_minutes=lookback_minutes,
            limit=limit,
        )

    @app.get("/api/v1/runbooks")
    async def search_runbooks(
        q: str = Query(default="ERR", min_length=2, max_length=300),
        error_code: str | None = Query(default=None, max_length=40),
        top_k: int = Query(default=5, ge=1, le=8),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        chunks = await container.knowledge_store.search_runbooks(
            auth, query=q, error_code_filter=error_code, top_k=top_k
        )
        return {
            "chunks": [
                {**c.model_dump(exclude={"allowed_roles"}), "allowed_roles": sorted(r.value for r in c.allowed_roles)}
                for c in chunks
            ]
        }

    @app.get("/api/v1/runbooks/{chunk_id}")
    async def get_runbook_chunk(
        chunk_id: str,
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        chunk = await container.knowledge_store.get_chunk_by_id(auth, chunk_id)
        if chunk is None:
            raise ResourceNotFoundError(f"Runbook chunk '{chunk_id}' not found or access denied.")
        return {
            "chunk": {
                **chunk.model_dump(exclude={"allowed_roles"}),
                "allowed_roles": sorted(r.value for r in chunk.allowed_roles),
            }
        }

    @app.get("/api/v1/policies")
    async def list_policies(auth: AuthContext = Depends(require_auth)) -> dict[str, Any]:
        policies = await container.state_store.list_device_policies(auth)
        return {"policies": [p.model_dump() for p in policies]}

    # ------------------------------------------------------------------
    # 3b. Bounded Live Telemetry Ingestion (Machine X-Ingest-Key Channel)
    # ------------------------------------------------------------------
    @app.post("/api/v1/ingest/metrics")
    async def ingest_metrics_endpoint(
        body: IngestMetricsRequest,
        tenant_id: str = Depends(require_ingest_tenant),
    ) -> dict[str, Any]:
        res = await container.ingest_service.ingest_metrics(tenant_id, body.items)
        return {"tenant_id": tenant_id, **res}

    @app.post("/api/v1/ingest/netflow")
    async def ingest_netflow_endpoint(
        body: IngestNetFlowRequest,
        tenant_id: str = Depends(require_ingest_tenant),
    ) -> dict[str, Any]:
        res = await container.ingest_service.ingest_netflow(tenant_id, body.items)
        return {"tenant_id": tenant_id, **res}

    @app.post("/api/v1/ingest/logs")
    async def ingest_logs_endpoint(
        body: IngestLogsRequest,
        tenant_id: str = Depends(require_ingest_tenant),
    ) -> dict[str, Any]:
        res = await container.ingest_service.ingest_logs(tenant_id, body.items)
        return {"tenant_id": tenant_id, **res}

    @app.get("/api/v1/outbox")
    async def list_outbox_events(
        status: OutboxStatus | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        events = await container.state_store.list_outbox_events(auth, status=status, limit=limit)
        return {"outbox_events": [ev.model_dump() for ev in events]}

    # ------------------------------------------------------------------
    # 4. Hardened Screenshot Attachments (RT-04)
    # ------------------------------------------------------------------
    upload_semaphore = asyncio.Semaphore(4)

    @app.post("/api/v1/copilot/attachments")
    async def upload_attachment(
        file: UploadFile = File(...),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        raw = await read_bounded_upload(file)
        # AUD-06: Offload CPU-bound Pillow decode/re-encode to thread pool + bounded concurrency
        async with upload_semaphore:
            record = await asyncio.to_thread(
                validate_and_strip_image_bytes, raw, auth=auth, filename=file.filename
            )
        await container.state_store.save_attachment(record)
        return {
            "attachment": {
                "attachment_id": record.attachment_id,
                "filename": record.filename,
                "content_type": record.content_type,
                "size_bytes": record.size_bytes,
                "width": record.width,
                "height": record.height,
                "sha256_hex": record.sha256_hex,
                "expires_at_iso": record.expires_at_iso,
                "preview_url": f"/api/v1/copilot/attachments/{record.attachment_id}",
            }
        }

    @app.get("/api/v1/copilot/attachments/{attachment_id}")
    async def get_attachment_preview(
        attachment_id: str,
        auth: AuthContext = Depends(require_auth),
    ) -> Response:
        record = await container.state_store.get_attachment(auth, attachment_id)
        if record is None:
            raise ResourceNotFoundError(f"Attachment '{attachment_id}' not found or access denied.")
        raw_bytes = base64.b64decode(record.storage_bytes_b64)
        return Response(
            content=raw_bytes,
            media_type=record.content_type,
            headers={
                "Content-Security-Policy": "default-src 'none'",
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
            },
        )

    # ------------------------------------------------------------------
    # 5. Sidecar Copilot SSE Investigation & Reload History (RT-08, RT-11)
    # ------------------------------------------------------------------
    @app.post("/api/v1/copilot/investigate")
    async def investigate_sse(
        body: InvestigationRequest,
        request: Request,
        auth: AuthContext = Depends(require_auth),
    ) -> StreamingResponse:
        # AUD-03: Enforce SEC_ADMIN RBAC on per-request mode_override in production
        tenant_mode = container.model_gateway.get_mode(auth.tenant_id)
        if (
            body.mode_override is not None
            and body.mode_override != tenant_mode
            and container.settings.app_env == "production"
            and not auth.has_role(Role.SEC_ADMIN)
        ):
            raise InsufficientRoleError("Overriding LLM mode in production requires sec_admin.")

        # Fail-fast cloud egress lock before acquiring slot or touching DBs
        target_mode = body.mode_override or tenant_mode
        if target_mode == "cloud" and not container.model_gateway.allow_cloud_egress:
            raise ValidationFailedError(
                "Cloud LLM mode is disabled while ALLOW_CLOUD_EGRESS=false (data sovereignty lock)."
            )

        # RT-08 / AUD-12: Entry-point SSE admission control BEFORE touching DBs,
        # paired with idempotent synchronous release via both generator finally & BackgroundTask!
        await container.admission.acquire_slot(auth)
        slot_released = False

        def release_once() -> None:
            nonlocal slot_released
            if not slot_released:
                slot_released = True
                container.admission.release_slot_sync(auth)

        trace_id = getattr(request.state, "trace_id", f"tr-{uuid.uuid4().hex[:16]}")

        async def event_stream() -> AsyncIterator[str]:
            queue: asyncio.Queue[tuple[str, dict[str, Any]] | None] = asyncio.Queue()

            async def push_event(event_name: str, payload: dict[str, Any]) -> None:
                await queue.put((event_name, payload))

            async def run_orchestrator() -> None:
                try:
                    await container.orchestrator.investigate(
                        auth,
                        body,
                        trace_id=trace_id,
                        on_event=push_event,
                    )
                except SentinelOpsError as exc:
                    await queue.put(
                        (
                            "error",
                            {"code": exc.code, "message": exc.message, "trace_id": trace_id},
                        )
                    )
                except Exception:
                    logger.exception("SSE investigation failure trace_id=%s", trace_id)
                    await queue.put(
                        (
                            "error",
                            {
                                "code": "INTERNAL_ERROR",
                                "message": "Investigation stream interrupted safely.",
                                "trace_id": trace_id,
                            },
                        )
                    )
                finally:
                    await queue.put(None)

            task = asyncio.create_task(run_orchestrator())
            container.active_sse_tasks.add(task)
            task.add_done_callback(container.active_sse_tasks.discard)
            try:
                while True:
                    item = await queue.get()
                    if item is None:
                        break
                    ev_name, ev_payload = item
                    yield _format_sse(ev_name, ev_payload)
            finally:
                if not task.done():
                    task.cancel()
                release_once()

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            background=BackgroundTask(release_once),
            headers={
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
                "X-Trace-Id": trace_id,
            },
        )

    @app.get("/api/v1/copilot/investigations")
    async def list_investigations(
        incident_id: str | None = Query(default=None, max_length=64),
        limit: int = Query(default=30, ge=1, le=100),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        records = await container.state_store.list_investigations(
            auth, incident_id=incident_id, limit=limit
        )
        return {"investigations": [r.model_dump() for r in records]}

    # ------------------------------------------------------------------
    # 6. Action Diff Proposals & ACID Approve / Reject / Rollback
    # ------------------------------------------------------------------
    @app.get("/api/v1/proposals")
    async def list_proposals(
        incident_id: str | None = Query(default=None, max_length=64),
        status: ProposalStatus | None = Query(default=None),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        proposals = await container.state_store.list_proposals(
            auth, incident_id=incident_id, status=status
        )
        return {"proposals": [p.model_dump() for p in proposals]}

    @app.post("/api/v1/proposals/{proposal_id}/approve")
    async def approve_proposal(
        proposal_id: str,
        request: Request,
        body: ProposalDecisionBody | None = None,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        if not idempotency_key:
            raise ValidationFailedError("Idempotency-Key header is required.")
        payload = body.model_dump() if body is not None else {}
        req_hash = compute_request_hash("POST", f"/api/v1/proposals/{proposal_id}/approve", payload)
        trace_id = getattr(request.state, "trace_id", f"tr-{uuid.uuid4().hex[:16]}")
        result = await container.state_store.approve_proposal(
            auth,
            proposal_id=proposal_id,
            idempotency_key=idempotency_key,
            request_hash=req_hash,
            trace_id=trace_id,
            decision_reason=(body.decision_reason if body else "Approved via SentinelOps Console"),
        )
        if not result.replayed:
            container.metrics.record_proposal_event(
                action_type=result.proposal.action_type.value,
                event="approved",
            )
            container.trigger_outbox_dispatch()
        return result.model_dump()

    @app.post("/api/v1/proposals/{proposal_id}/reject")
    async def reject_proposal(
        proposal_id: str,
        request: Request,
        body: RejectProposalBody,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        if not idempotency_key:
            raise ValidationFailedError("Idempotency-Key header is required.")
        req_hash = compute_request_hash(
            "POST", f"/api/v1/proposals/{proposal_id}/reject", body.model_dump()
        )
        trace_id = getattr(request.state, "trace_id", f"tr-{uuid.uuid4().hex[:16]}")
        result = await container.state_store.reject_proposal(
            auth,
            proposal_id=proposal_id,
            idempotency_key=idempotency_key,
            request_hash=req_hash,
            trace_id=trace_id,
            decision_reason=body.decision_reason,
        )
        if not result.replayed:
            container.metrics.record_proposal_event(
                action_type=result.proposal.action_type.value,
                event="rejected",
            )
            container.record_rejection_signal(
                tenant_id=auth.tenant_id,
                proposal_id=proposal_id,
                action_type=result.proposal.action_type.value,
                reason=body.decision_reason,
                actor_user_id=auth.user_id,
            )
        return result.model_dump()

    @app.post("/api/v1/proposals/{proposal_id}/rollback")
    async def rollback_proposal(
        proposal_id: str,
        request: Request,
        body: ProposalDecisionBody | None = None,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        if not idempotency_key:
            raise ValidationFailedError("Idempotency-Key header is required.")
        payload = body.model_dump() if body is not None else {}
        req_hash = compute_request_hash("POST", f"/api/v1/proposals/{proposal_id}/rollback", payload)
        trace_id = getattr(request.state, "trace_id", f"tr-{uuid.uuid4().hex[:16]}")
        result = await container.state_store.rollback_proposal(
            auth,
            proposal_id=proposal_id,
            idempotency_key=idempotency_key,
            request_hash=req_hash,
            trace_id=trace_id,
            decision_reason=(body.decision_reason if body else "Rolled back via SentinelOps Console"),
        )
        if not result.replayed:
            container.metrics.record_proposal_event(
                action_type=result.proposal.action_type.value,
                event="rolled_back",
            )
            container.trigger_outbox_dispatch()
        return result.model_dump()

    # ------------------------------------------------------------------
    # 7. Hash-Chained Audit Ledger & Latest Golden Eval Report
    # ------------------------------------------------------------------
    @app.get("/api/v1/audit/ledger")
    async def get_audit_ledger(
        limit: int = Query(default=200, ge=1, le=500),
        auth: AuthContext = Depends(require_auth),
    ) -> dict[str, Any]:
        entries = await container.state_store.list_audit_entries(auth, limit=limit)
        if auth.has_role(Role.SEC_ADMIN):
            return {"entries": [e.model_dump() for e in entries], "redacted": False}
        # P2-05: The FULL ledger (evidence IDs incl. SOP-SEC-*, policy before/after
        # snapshots, decision reasons) is SEC_ADMIN-only per Contract §1. Non-admins get
        # the structural chain view (seq/actor/event/target/hashes) with sensitive fields
        # masked; server-side `/audit/verify` still checks the untouched rows.
        return {
            "entries": [
                {**e.model_dump(), "retrieved_evidence_ids": [], "payload_diff": {}, "redacted": True}
                for e in entries
            ],
            "redacted": True,
        }

    @app.get("/api/v1/audit/verify")
    async def verify_audit_ledger(auth: AuthContext = Depends(require_auth)) -> dict[str, Any]:
        result = await container.state_store.verify_audit_chain(auth)
        return result.model_dump()

    @app.get("/api/v1/evals/latest")
    async def latest_eval_report(auth: AuthContext = Depends(require_auth)) -> dict[str, Any]:
        path = container.eval_report_path
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
        return {
            "status": "pending_run",
            "message": "Run `python -m backend.eval_runner --mode replay` to populate the 25-case Golden Eval report.",
            "summary": None,
            "categories": [],
            "cases": [],
        }

    return app
