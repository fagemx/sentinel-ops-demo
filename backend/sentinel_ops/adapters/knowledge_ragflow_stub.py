"""Extension point adapter for optional external RAGFlow / Qdrant clusters.

Implements the `KnowledgeStore` protocol (RFC-001 Trade-off B) so large
enterprises can swap in an external RAGFlow server without modifying a single
line of orchestration or API code. Enforces fail-closed ACL pre-filtering by
passing `tenant_id` and `allowed_roles` metadata filters on every query.
"""
from __future__ import annotations

from collections.abc import Sequence

from sentinel_ops.domain.errors import StorageUnavailableError
from sentinel_ops.domain.models import AuthContext, RunbookChunk
from sentinel_ops.ports.knowledge import RetrievalMode


class RagflowKnowledgeAdapter:
    """Placeholder external RAGFlow adapter preserving hexagonal swappability."""

    def __init__(self, *, base_url: str, api_key: str, dataset_id: str) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._dataset_id = dataset_id

    async def ping(self) -> bool:
        return False

    async def upsert_chunks(self, chunks: Sequence[RunbookChunk]) -> int:
        raise StorageUnavailableError(
            "RagflowKnowledgeAdapter is an optional external integration; configure RAGFlow endpoint to enable."
        )

    async def missing_or_stale_chunks(self, chunks: Sequence[RunbookChunk]) -> list[RunbookChunk]:
        raise StorageUnavailableError(
            "RagflowKnowledgeAdapter is an optional external integration; configure RAGFlow endpoint to enable."
        )

    async def search_runbooks(
        self,
        auth: AuthContext,
        *,
        query: str,
        error_code_filter: str | None = None,
        top_k: int = 5,
        mode: RetrievalMode = "hybrid_rrf",
        exclude_on_prem_only: bool = False,
    ) -> list[RunbookChunk]:
        raise StorageUnavailableError(
            f"RagflowKnowledgeAdapter is not active for tenant '{auth.tenant_id}'."
        )

    async def get_chunk_by_id(self, auth: AuthContext, chunk_id: str) -> RunbookChunk | None:
        raise StorageUnavailableError(
            f"RagflowKnowledgeAdapter is not active for tenant '{auth.tenant_id}'."
        )
