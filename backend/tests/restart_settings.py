"""Shared by the embedded, PostgreSQL and concurrent restart test processes."""
from pydantic_settings import SettingsConfigDict

from sentinel_ops.domain.config import Settings


class RestartSettings(Settings):
    """Use explicit test inputs and model defaults, never a developer's service configuration."""

    model_config = SettingsConfigDict(env_file=None)

    @classmethod
    def settings_customise_sources(cls, settings_cls, init_settings, **unused):
        return (init_settings,)

    def __init__(self, **kwargs):
        super().__init__(
            app_env="test", llm_mode="replay", allow_cloud_egress=False,
            embedding_provider="local_hash_multilingual", reranker_provider="none",
            correlator_enabled=False, actuation_webhook_url="", duckdb_path=":memory:", **kwargs,
        )
