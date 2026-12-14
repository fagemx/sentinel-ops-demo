"""Two-Stage RAG Rerankers (Zero-Network Cross-Scorer & Production BGE-Reranker HTTP).

Provides:
1. `LexicalCrossEncoderReranker`: Deterministic, sub-millisecond query-document
   interaction reranker for offline CI & ablations. Scores exact error-code
   alignment, section/table-header focus, multilingual Latin + CJK bigram overlap,
   and first-stage RRF prior fusion.
2. `HttpCrossEncoderReranker`: Production adapter for self-hosted HuggingFace TEI,
   vLLM, or Cohere/Jina-compatible `/v1/rerank` endpoints running `BAAI/bge-reranker-v2-m3`.
   Fails open to Stage-1 Hybrid RRF order if the reranker service times out.
"""
from __future__ import annotations

import logging
import re
from collections.abc import Sequence

import httpx

from sentinel_ops.domain.models import RunbookChunk

logger = logging.getLogger("sentinel_ops.reranker")

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._-]{1,48}", re.IGNORECASE)
_CODE_RE = re.compile(r"\b(?:ERR|SW|FW|CVE)[-_][A-Z0-9_-]{3,}\b", re.IGNORECASE)
_CJK_RE = re.compile(r"[\u3040-\u30ff\u3400-\u9fff]+")


def _extract_terms(text: str) -> tuple[set[str], set[str], set[str]]:
    lowered = text.lower()
    latin = set(_TOKEN_RE.findall(lowered))
    codes = {c.upper() for c in _CODE_RE.findall(text)}
    cjk_bigrams: set[str] = set()
    for seg in _CJK_RE.findall(text):
        if len(seg) == 1:
            cjk_bigrams.add(seg)
        else:
            for i in range(len(seg) - 1):
                cjk_bigrams.add(seg[i : i + 2])
    return latin, codes, cjk_bigrams


class LexicalCrossEncoderReranker:
    """Deterministic Stage-2 cross-interaction reranker for multilingual ops SOPs."""

    @property
    def provider_name(self) -> str:
        return "local_cross_scorer"

    def rerank(
        self,
        query: str,
        chunks: Sequence[RunbookChunk],
        *,
        top_k: int,
    ) -> list[RunbookChunk]:
        if not chunks or top_k <= 0:
            return []
        if len(chunks) <= 1:
            return list(chunks[:top_k])

        q_latin, q_codes, q_cjk = _extract_terms(query)
        q_total_terms = max(len(q_latin) + len(q_cjk), 1)
        scored: list[tuple[float, int, RunbookChunk]] = []

        for rank_idx, chunk in enumerate(chunks):
            header_text = f"{chunk.doc_title} {chunk.section_header} {chunk.table_header or ''}"
            body_text = f"{header_text}\n{chunk.content}"

            h_latin, h_codes, h_cjk = _extract_terms(header_text)
            b_latin, b_codes, b_cjk = _extract_terms(body_text)
            chunk_codes = {c.upper() for c in chunk.error_codes} | b_codes | h_codes

            # 1. Exact error-code / CVE match signal (highest operational precision)
            code_hits = len(q_codes & chunk_codes)
            code_score = 3.0 * (code_hits / max(len(q_codes), 1)) if q_codes else 0.0

            # 2. Title / section / cross-page table header focus signal
            header_hits = len(q_latin & h_latin) + len(q_cjk & h_cjk)
            header_score = 1.6 * (header_hits / q_total_terms)

            # 3. Full-body multilingual lexical coverage
            body_hits = len(q_latin & b_latin) + len(q_cjk & b_cjk)
            body_score = 1.2 * (body_hits / q_total_terms)

            # 4. Exact substring phrase match bonus
            q_clean = query.strip().lower()
            phrase_bonus = 0.6 if len(q_clean) >= 4 and q_clean in body_text.lower() else 0.0

            # 5. Stage-1 Hybrid RRF prior (preserves strong cross-lingual dense semantic hits!)
            stage1_prior = 1.0 / (rank_idx + 2.0)

            total = code_score + header_score + body_score + phrase_bonus + stage1_prior
            scored.append((total, -rank_idx, chunk))

        scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
        return [chunk for _, _, chunk in scored[:top_k]]


class HttpCrossEncoderReranker:
    """Production HTTP reranker for self-hosted `BAAI/bge-reranker-v2-m3` (TEI / vLLM / Jina)."""

    def __init__(
        self,
        *,
        base_url: str,
        model: str = "BAAI/bge-reranker-v2-m3",
        api_key: str = "",
        timeout_seconds: float = 4.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._api_key = api_key
        self._timeout = timeout_seconds

    @property
    def provider_name(self) -> str:
        return f"http_bge_reranker:{self._model}"

    def rerank(
        self,
        query: str,
        chunks: Sequence[RunbookChunk],
        *,
        top_k: int,
    ) -> list[RunbookChunk]:
        if not chunks or top_k <= 0:
            return []
        if len(chunks) <= 1:
            return list(chunks[:top_k])

        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        docs = [
            f"{c.doc_title} | {c.section_header}\n{c.table_header or ''}\n{c.content}"
            for c in chunks
        ]
        payload = {
            "model": self._model,
            "query": query,
            "documents": docs,
            "top_n": min(top_k, len(chunks)),
        }
        try:
            with httpx.Client(timeout=self._timeout) as client:
                resp = client.post(f"{self._base_url}/v1/rerank", headers=headers, json=payload)
            if resp.status_code >= 400:
                logger.warning("Reranker HTTP %s; failing open to Stage-1 RRF order.", resp.status_code)
                return list(chunks[:top_k])
            data = resp.json()
            results = data.get("results") or []
            if not isinstance(results, list) or not results:
                return list(chunks[:top_k])
            ranked: list[tuple[float, RunbookChunk]] = []
            seen: set[int] = set()
            for item in results:
                if not isinstance(item, dict):
                    continue
                idx = item.get("index")
                score = item.get("relevance_score", item.get("score", 0.0))
                if isinstance(idx, int) and 0 <= idx < len(chunks) and idx not in seen:
                    seen.add(idx)
                    ranked.append((float(score), chunks[idx]))
            ranked.sort(key=lambda pair: pair[0], reverse=True)
            ordered = [c for _, c in ranked[:top_k]]
            if len(ordered) < min(top_k, len(chunks)):
                for i, c in enumerate(chunks):
                    if i not in seen and len(ordered) < top_k:
                        ordered.append(c)
            return ordered
        except (httpx.HTTPError, ValueError, TypeError) as exc:
            logger.warning("Reranker unreachable (%s); failing open to Stage-1 RRF order.", exc)
            return list(chunks[:top_k])
