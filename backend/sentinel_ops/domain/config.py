"""Application configuration with fail-closed production secret enforcement."""
from __future__ import annotations

from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from sentinel_ops.domain.errors import ValidationFailedError

_DEV_SECRET_MARKERS = ("CHANGE_ME", "_dev_", "sentinel_dev_pw", "sentinel_ch_")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: Literal["development", "test", "production"] = "development"
    seed_on_startup: bool = True
    app_host: str = "0.0.0.0"
    app_port: int = 8000
    allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    jwt_signing_key: str = "CHANGE_ME_DEV_ONLY_32_BYTE_MINIMUM_KEY"
    csrf_secret_key: str = "CHANGE_ME_DEV_ONLY_CSRF_KEY"

    protected_never_block_cidrs: str = "1.1.1.1/32,8.8.8.8/32,9.9.9.9/32,203.0.113.1/32"

    storage_profile: Literal["embedded", "microservice"] = "embedded"
    sqlite_path: str = ":memory:"
    duckdb_path: str = ":memory:"

    postgres_dsn: str = "postgresql+asyncpg://sentinel:sentinel_dev_pw@localhost:5432/sentinel_ops"

    clickhouse_http_url: str = "http://localhost:8123"
    clickhouse_db: str = "sentinel_telemetry"
    clickhouse_ingest_user: str = "sentinel_ingest"
    clickhouse_ingest_password: str = "sentinel_ch_ingest_dev_pw"
    clickhouse_ro_user: str = "sentinel_ro"
    clickhouse_ro_password: str = "sentinel_ch_ro_dev_pw"

    allow_cloud_egress: bool = False
    llm_mode: Literal["replay", "local", "cloud"] = "replay"
    llm_concurrency_limit: int = Field(default=4, ge=1, le=32)
    llm_queue_acquire_timeout_seconds: float = Field(default=3.0, ge=0.5, le=15.0)
    llm_timeout_seconds: float = Field(default=12.0, ge=1.0, le=60.0)
    llm_max_tool_steps: int = Field(default=3, ge=1, le=3)
    # S11 candidate, off by default: comma list of `intent`, `taint`, `binding`.
    proposal_admission_rules: str = ""

    sse_max_per_user: int = Field(default=2, ge=1, le=16)
    sse_max_per_tenant: int = Field(default=8, ge=1, le=64)
    sse_max_global_inflight: int = Field(default=16, ge=1, le=128)

    cloud_llm_base_url: str = "https://api.openai.com/v1"
    cloud_llm_api_key: str = ""
    cloud_llm_model: str = "gpt-4.1-mini"

    local_llm_base_url: str = "http://localhost:11434/v1"
    local_llm_model: str = "qwen2.5:14b-instruct-q4_K_M"
    local_llm_reasoning_effort: Literal["", "none", "low", "medium", "high"] = "none"

    embedding_provider: Literal["local_hash_multilingual", "http_bge_m3"] = "local_hash_multilingual"
    embedding_model: str = "BAAI/bge-m3"
    embedding_base_url: str = "http://localhost:11434/v1"
    embedding_api_key: str = ""
    embedding_dimensions: int = Field(default=1024, ge=64, le=4096)

    reranker_provider: Literal["none", "local_cross_scorer", "http_bge_reranker"] = "none"
    reranker_model: str = "BAAI/bge-reranker-v2-m3"
    reranker_base_url: str = "http://localhost:8081"
    reranker_api_key: str = ""

    # Enterprise OIDC / SSO (Keycloak / Entra ID / Okta / ADFS) — fail-closed when empty
    oidc_issuer_url: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_redirect_uri: str = "http://localhost:5173/api/v1/auth/oidc/callback"
    oidc_admin_group: str = "sentinel-sec-admin"
    oidc_default_tenant: str = "tenant_alpha"

    # Live telemetry ingestion, background incident correlation & transactional outbox actuation
    ingest_api_keys: str = ""
    correlator_enabled: bool = False
    correlator_interval_seconds: float = Field(default=5.0, ge=1.0, le=300.0)
    actuation_webhook_url: str = ""
    actuation_webhook_secret: str = "CHANGE_ME_DEV_ACTUATION_SECRET"
    actuation_timeout_seconds: float = Field(default=4.0, ge=0.5, le=30.0)
    actuation_max_attempts: int = Field(default=3, ge=1, le=5)
    outbox_poll_interval_seconds: float = Field(default=1.0, ge=0.2, le=60.0)

    @property
    def allowed_origin_list(self) -> list[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]

    @property
    def protected_cidr_list(self) -> list[str]:
        return [c.strip() for c in self.protected_never_block_cidrs.split(",") if c.strip()]

    @property
    def ingest_key_to_tenant(self) -> dict[str, str]:
        """Map server-configured machine ingest API keys (`tenant_id:secret`) -> immutable tenant_id.

        Fail-closed in `production`: returns `{}` unless `INGEST_API_KEYS` is explicitly configured.
        """
        raw_cfg = self.ingest_api_keys.strip()
        if not raw_cfg:
            if self.app_env == "production":
                return {}
            return {
                "dev-ingest-alpha": "tenant_alpha",
                "dev-ingest-beta": "tenant_beta",
            }
        mapping: dict[str, str] = {}
        for entry in raw_cfg.split(","):
            raw = entry.strip()
            if not raw or ":" not in raw:
                continue
            tenant_id, key = raw.split(":", 1)
            tenant_id = tenant_id.strip()
            key = key.strip()
            if tenant_id and key:
                mapping[key] = tenant_id
        return mapping

    @property
    def configured_tenants(self) -> list[str]:
        tenants = set(self.ingest_key_to_tenant.values())
        if not tenants and self.app_env != "production":
            tenants = {"tenant_alpha"}
        return sorted(tenants)

    @property
    def oidc_enabled(self) -> bool:
        return bool(
            self.oidc_issuer_url.strip()
            and self.oidc_client_id.strip()
            and self.oidc_client_secret.strip()
        )

    def validate_startup_invariants(self) -> None:
        """Fail-closed startup checks for production secrets and egress policy (RT-01/03/10)."""
        if self.llm_mode == "cloud" and not self.allow_cloud_egress:
            raise ValidationFailedError(
                "LLM_MODE=cloud is blocked while ALLOW_CLOUD_EGRESS=false (data sovereignty lock)."
            )

        if self.app_env != "production":
            return

        secret_fields = {
            "JWT_SIGNING_KEY": self.jwt_signing_key,
            "CSRF_SECRET_KEY": self.csrf_secret_key,
            "POSTGRES_DSN": self.postgres_dsn,
            "CLICKHOUSE_INGEST_PASSWORD": self.clickhouse_ingest_password,
            "CLICKHOUSE_RO_PASSWORD": self.clickhouse_ro_password,
        }
        if self.actuation_webhook_url.strip():
            secret_fields["ACTUATION_WEBHOOK_SECRET"] = self.actuation_webhook_secret
        if self.oidc_issuer_url.strip():
            secret_fields["OIDC_CLIENT_SECRET"] = self.oidc_client_secret
        for name, value in secret_fields.items():
            if not value or any(marker in value for marker in _DEV_SECRET_MARKERS):
                raise ValidationFailedError(
                    f"Production startup refused: {name} still uses a development default or is empty."
                )
        if self.ingest_api_keys.strip() and any(
            marker in self.ingest_api_keys for marker in _DEV_SECRET_MARKERS
        ):
            raise ValidationFailedError(
                "Production startup refused: INGEST_API_KEYS still uses a development default."
            )
        if len(self.jwt_signing_key) < 32:
            raise ValidationFailedError(
                "Production startup refused: JWT_SIGNING_KEY must be at least 32 characters."
            )
