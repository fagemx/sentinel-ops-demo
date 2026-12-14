"""ASGI entrypoint for running SentinelOps (`uvicorn sentinel_ops.main:app`)."""
from __future__ import annotations

from pathlib import Path

from sentinel_ops.api.app import create_app
from sentinel_ops.domain.config import Settings

_ROOT = Path(__file__).resolve().parents[2]
_settings = Settings()
app = create_app(
    _settings,
    seed_on_startup=_settings.seed_on_startup,
    papercuts_path=_ROOT / "signals" / "papercuts.jsonl",
)
