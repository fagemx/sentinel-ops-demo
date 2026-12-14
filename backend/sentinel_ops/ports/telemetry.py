"""Port protocol for OLAP columnar telemetry storage (DuckDB / ClickHouse)."""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Protocol, runtime_checkable

from sentinel_ops.domain.models import (
    AuthContext,
    LogSearchResult,
    MetricType,
    Severity,
    TelemetryBaseline,
    TelemetrySummary,
)


@runtime_checkable
class TelemetryStore(Protocol):
    """Read-only query contract for AI tools + separate ingest methods for seeding."""

    async def ping(self) -> bool: ...

    async def ingest_metrics(self, tenant_id: str, rows: Sequence[dict[str, Any]]) -> int: ...

    async def ingest_netflow(self, tenant_id: str, rows: Sequence[dict[str, Any]]) -> int: ...

    async def ingest_logs(self, tenant_id: str, rows: Sequence[dict[str, Any]]) -> int: ...

    async def get_metric_baseline(
        self,
        tenant_id: str,
        *,
        host_id: str,
        metric_name: str,
        lookback_minutes: int = 180,
    ) -> TelemetryBaseline | None: ...

    async def get_netflow_baseline(
        self,
        tenant_id: str,
        *,
        host_id: str,
        lookback_minutes: int = 180,
    ) -> TelemetryBaseline | None: ...

    async def query_telemetry_metrics(
        self,
        auth: AuthContext,
        *,
        host_id: str | None,
        metric_type: MetricType,
        lookback_minutes: int,
    ) -> TelemetrySummary: ...

    async def search_structured_logs(
        self,
        auth: AuthContext,
        *,
        host_id: str | None = None,
        severity_min: Severity | None = None,
        src_ip: str | None = None,
        keyword: str | None = None,
        lookback_minutes: int = 180,
        limit: int = 50,
    ) -> LogSearchResult: ...

    async def get_overview_stats(
        self,
        auth: AuthContext,
        *,
        host_id: str | None = None,
        lookback_minutes: int = 180,
        limit: int = 50,
    ) -> dict[str, Any]: ...
