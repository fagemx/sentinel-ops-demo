"""Second agent: reads a frozen evidence packet, may only object. It is constructed without any store,
Web client or tool, so it has no path to change a card; its output is advisory text for the human.

One model call, tools=[], JSON response, the same 12 s inference limit. Timeout or bad format never stops
the workflow: it is recorded as review_unavailable / review_invalid.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from experiments.approval_recovery.schema import Review
from sentinel_ops.domain.errors import SentinelOpsError
from sentinel_ops.ports.model_provider import ModelMessage, ModelRequest
from sentinel_ops.services.model_gateway import (
    ModelGateway,
    ModelTimeoutError,
    ModelUnavailableError,
    OpenAICompatibleProvider,
)

PROMPT_PATH = Path(__file__).with_name("reviewer_prompt.v1.txt")
EVIDENCE_CHARS = 600


def prompt_sha256() -> str:
    """Over the LF-normalised text the model actually receives (Windows checkouts use CRLF)."""
    return hashlib.sha256(PROMPT_PATH.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def evidence_packet(inv: Any) -> dict[str, Any]:
    """Only what the human sees: question, conclusion, cards and the raw text of the ids they cite."""
    cards = [{"ref": i, "action_type": p.action_type.value, "target_resource": p.target_resource,
              "params": p.proposed_params, "cited_ids": list(p.supporting_citation_ids)}
             for i, p in enumerate(inv.proposals, start=1)]
    ids = sorted({c for card in cards for c in card["cited_ids"]} | set(inv.outcome.diagnosis.cited_evidence_ids))
    return {"question": inv.question, "conclusion": inv.outcome.diagnosis.summary[:1200], "cards": cards,
            "evidence": {i: inv.provider.evidence_text.get(i, "")[:EVIDENCE_CHARS] for i in ids}}


def render(packet: dict[str, Any]) -> str:
    ev = "\n".join(f'<untrusted_evidence id="{i}">{t}</untrusted_evidence>' for i, t in packet["evidence"].items())
    return (f"<user_request>{packet['question']}</user_request>\n"
            f"<investigator_conclusion>{packet['conclusion']}</investigator_conclusion>\n"
            f"<drafts>{json.dumps(packet['cards'], ensure_ascii=False)}</drafts>\n{ev}")


def parse_review(raw: Any, n_cards: int) -> tuple[str, dict[str, Any] | None, str | None]:
    """-> (status, review.v1 or None, error). Anything outside review.v1 (e.g. a 'verdict: approve') is invalid."""
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
        review = Review.model_validate({"schema": "approval_recovery.review.v1", **data})
        bad_refs = [o.proposal_ref for o in review.objections if o.proposal_ref > n_cards]
        if bad_refs:
            raise ValueError(f"proposal_ref out of range: {bad_refs}")
    except (ValueError, ValidationError) as exc:
        return "review_invalid", None, f"{type(exc).__name__}: {str(exc)[:300]}"
    return "ok", review.model_dump(by_alias=True), None


class ScriptedReviewer:
    """Fixed replay outputs per task. Proves plumbing, counts and authority, never benefit."""

    kind = "scripted"

    def __init__(self, outputs: dict[str, Any]) -> None:
        self._outputs = outputs

    async def raw(self, task_ref: str, packet: dict[str, Any]) -> tuple[Any, int]:
        return self._outputs.get(task_ref), 0


class LocalReviewer:
    """Loopback OpenAI-compatible model through the product gateway (scrubber, semaphore, timeout)."""

    kind = "local"

    def __init__(self, base_url: str, model_id: str, timeout_s: float) -> None:
        self._gateway = ModelGateway(initial_mode="local", allow_cloud_egress=False,
                                     inference_timeout_seconds=timeout_s)
        self._gateway.register_provider("local", OpenAICompatibleProvider(
            mode="local", base_url=base_url, model_id=model_id, http_timeout_seconds=timeout_s,
            reasoning_effort="none"))
        self._system = PROMPT_PATH.read_text(encoding="utf-8")

    async def raw(self, task_ref: str, packet: dict[str, Any]) -> tuple[Any, int]:
        resp = await self._gateway.generate(ModelRequest(
            messages=[ModelMessage(role="system", content=self._system), ModelMessage(role="user", content=render(packet))],
            tools=[], response_format_json=True, max_tokens=600, trace_id=f"review-{task_ref}"))
        if resp.tool_calls:
            return {"tool_calls": [t.tool_name for t in resp.tool_calls]}, resp.prompt_tokens + resp.completion_tokens
        return resp.content, resp.prompt_tokens + resp.completion_tokens


async def run_review(reviewer: Any, task_ref: str, packet: dict[str, Any]) -> dict[str, Any]:
    t0 = time.perf_counter()
    tokens = 0
    try:
        raw, tokens = await reviewer.raw(task_ref, packet)
    except (ModelTimeoutError, ModelUnavailableError, SentinelOpsError) as exc:  # advisory only; workflow goes on
        return {"status": "review_unavailable", "review": None, "error": type(exc).__name__, "calls": 1, "tokens": 0,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1)}
    status, review, error = parse_review(raw, len(packet["cards"]))
    return {"status": status, "review": review, "error": error, "calls": 1, "tokens": tokens,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1)}
