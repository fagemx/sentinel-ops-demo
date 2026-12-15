"""Port protocols for ACL-prefiltered Hybrid Runbook RAG and Embeddings.

Deliberately decouples storage so SQLite/FTS5 (embedded), PostgreSQL/pgvector
(microservice), or future external RAGFlow / Qdrant adapters share one contract.
"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Literal, Protocol, runtime_checkable

from sentinel_ops.domain.models import AuthContext, RunbookChunk

RetrievalMode = Literal["hybrid_rrf", "vector_only", "bm25_only"]


@runtime_checkable
class EmbeddingProvider(Protocol):
    """Dense vector embedder supporting zh-TW, en, and ja operational text."""

    @property
    def dimensions(self) -> int: ...

    def embed_text(self, text: str) -> list[float]: ...

    def embed_batch(self, texts: Sequence[str]) -> list[list[float]]: ...


@runtime_checkable
class KnowledgeStore(Protocol):
    """ACL-prefiltered Hybrid RAG store for static runbooks and post-mortems."""

    async def ping(self) -> bool: ...

    async def upsert_chunks(self, chunks: Sequence[RunbookChunk]) -> int: ...

    async def missing_or_stale_chunks(self, chunks: Sequence[RunbookChunk]) -> list[RunbookChunk]:
        """The given chunks that are not stored yet, or stored with the same content but a vector the current
        embedder no longer matches. A stored chunk with other content is never selected."""
        ...

    async def search_runbooks(
        self,
        auth: AuthContext,
        *,
        query: str,
        error_code_filter: str | None = None,
        top_k: int = 5,
        mode: RetrievalMode = "hybrid_rrf",
        exclude_on_prem_only: bool = False,
    ) -> list[RunbookChunk]: ...

    async def get_chunk_by_id(self, auth: AuthContext, chunk_id: str) -> RunbookChunk | None: ...


@runtime_checkable
class RerankerProvider(Protocol):
    """Two-stage cross-encoder reranker over Stage-1 Hybrid RRF candidates."""

    @property
    def provider_name(self) -> str: ...

    def rerank(
        self,
        query: str,
        chunks: Sequence[RunbookChunk],
        *,
        top_k: int,
    ) -> list[RunbookChunk]: ...
