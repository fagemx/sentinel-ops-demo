"""Port protocol for south-bound device / firewall / ITSM actuation via Transactional Outbox."""
from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from sentinel_ops.domain.models import OutboxEvent


class ActuationResult(BaseModel):
    """Outcome of a single external device actuation or compensation call."""

    model_config = ConfigDict(frozen=True)

    ok: bool
    detail: str = ""
    status_code: int | None = None
    device_snapshot: dict[str, Any] = Field(default_factory=dict)


@runtime_checkable
class ActuationGateway(Protocol):
    """External south-bound gateway invoked ONLY by the async OutboxDispatcher (never inside DB tx)."""

    async def fetch_snapshot(self, *, tenant_id: str, target_resource: str) -> dict[str, Any]: ...

    async def dispatch(
        self, event: OutboxEvent, *, pre_snapshot: dict[str, Any]
    ) -> ActuationResult: ...

    async def compensate(
        self, event: OutboxEvent, *, pre_snapshot: dict[str, Any]
    ) -> ActuationResult: ...
