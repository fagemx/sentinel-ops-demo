"""Entry-point SSE Admission Controller (RT-08).

Fails fast with HTTP 429 BEFORE touching ClickHouse, DuckDB, or PostgreSQL when
per-user, per-tenant, or global inflight SSE quotas are reached.
"""
from __future__ import annotations

import asyncio
from collections import defaultdict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sentinel_ops.domain.errors import RateLimitedError
from sentinel_ops.domain.models import AuthContext


class SSEAdmissionController:
    """In-memory bounded slot tracker for concurrent SSE investigation streams."""

    def __init__(
        self,
        *,
        max_per_user: int = 2,
        max_per_tenant: int = 8,
        max_global: int = 16,
    ) -> None:
        self._max_per_user = max_per_user
        self._max_per_tenant = max_per_tenant
        self._max_global = max_global
        self._lock = asyncio.Lock()
        self._global_inflight = 0
        self._tenant_inflight: dict[str, int] = defaultdict(int)
        self._user_inflight: dict[tuple[str, str], int] = defaultdict(int)

    @property
    def global_inflight(self) -> int:
        return self._global_inflight

    async def acquire_slot(self, auth: AuthContext) -> None:
        user_key = (auth.tenant_id, auth.user_id)
        async with self._lock:
            if self._global_inflight >= self._max_global:
                raise RateLimitedError(
                    "Global investigation stream capacity reached; please retry shortly."
                )
            if self._tenant_inflight[auth.tenant_id] >= self._max_per_tenant:
                raise RateLimitedError(
                    "Tenant concurrent investigation stream limit reached; please wait for active runs."
                )
            if self._user_inflight[user_key] >= self._max_per_user:
                raise RateLimitedError(
                    "Per-user concurrent investigation limit reached (max active streams exceeded)."
                )
            self._global_inflight += 1
            self._tenant_inflight[auth.tenant_id] += 1
            self._user_inflight[user_key] += 1

    def release_slot_sync(self, auth: AuthContext) -> None:
        """Synchronous, cancellation-safe slot release (AUD-12: immune to CancelledError)."""
        user_key = (auth.tenant_id, auth.user_id)
        self._global_inflight = max(0, self._global_inflight - 1)
        self._tenant_inflight[auth.tenant_id] = max(0, self._tenant_inflight[auth.tenant_id] - 1)
        self._user_inflight[user_key] = max(0, self._user_inflight[user_key] - 1)

    async def release_slot(self, auth: AuthContext) -> None:
        self.release_slot_sync(auth)

    @asynccontextmanager
    async def admit(self, auth: AuthContext) -> AsyncIterator[None]:
        await self.acquire_slot(auth)
        try:
            yield
        finally:
            await self.release_slot(auth)
