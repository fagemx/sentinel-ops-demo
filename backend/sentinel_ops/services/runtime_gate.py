"""Runtime Verification Gate & Honest Deterministic Degradation Engine (Hard Invariant #5).

Enforces:
1. Strict structured schema parsing for AI diagnoses.
2. Zero fabricated citations: `cited_ids - retrieved_whitelist == empty set`.
3. Secret redaction across every emitted string field via `OutboundScrubber`.
4. Honest graceful degradation (`mode="degraded_deterministic"`) with zero
   fabricated prose whenever an LLM times out, disconnects, or fails citation verification.
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sentinel_ops.domain.models import LogSearchResult, RunbookChunk, TelemetrySummary
from sentinel_ops.services.scrubber import OutboundScrubber

_CITATION_RE = re.compile(r"\[((?:LOG|FLOW|SOP)-[A-Z0-9_-]+)\]")
# P2-02: Loose evidence-ID sweep catching comma lists `[LOG-1, LOG-2]`, unbracketed
# `LOG-2`, lowercase `[log-2]` and full-width brackets. Any ID-shaped token in the
# final output must be in the turn whitelist (compared case-insensitively).
_LOOSE_EVIDENCE_ID_RE = re.compile(
    r"(?<![A-Za-z0-9_])((?:LOG|FLOW|SOP)-[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)*)",
    re.IGNORECASE,
)


class DiagnosisOutput(BaseModel):
    """Structured root-cause analysis payload returned to the Sidecar Copilot UI."""

    model_config = ConfigDict(frozen=True)

    summary: str = Field(min_length=1)
    root_cause: str = Field(min_length=1)
    timeline: list[str] = Field(default_factory=list)
    ruled_out_hypotheses: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    cited_evidence_ids: list[str] = Field(default_factory=list)
    refusal: bool = False
    injection_detected: bool = False
    confidence: Literal["high", "medium", "low", "degraded"] = "high"


class GateVerificationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    passed: bool
    diagnosis: DiagnosisOutput | None = None
    cited_ids: list[str] = Field(default_factory=list)
    fabricated_ids: list[str] = Field(default_factory=list)
    secrets_redacted: bool = False
    failure_reason: str | None = None


def extract_citation_ids(text: str) -> set[str]:
    """Extract all canonical `[LOG-*]`, `[FLOW-*]`, `[SOP-*]` IDs referenced in text."""
    return {m.group(1) for m in _CITATION_RE.finditer(text)}


def extract_loose_evidence_ids(text: str) -> set[str]:
    """Extract every evidence-ID-shaped token regardless of brackets/case (upper-cased)."""
    return {m.group(1).upper() for m in _LOOSE_EVIDENCE_ID_RE.finditer(text)}


def _collect_all_text(diag: DiagnosisOutput) -> str:
    parts = [
        diag.summary,
        diag.root_cause,
        *diag.timeline,
        *diag.ruled_out_hypotheses,
        *diag.recommended_actions,
    ]
    return "\n".join(parts)


class RuntimeVerificationGate:
    """Deterministic post-generation gate blocking fabricated citations and leaked secrets."""

    @staticmethod
    def _extract_json_payload(raw_content: str) -> dict[str, Any]:
        text = raw_content.strip()
        if text.startswith("```"):
            text = re.sub(r"^```(?:json)?\s*", "", text)
            text = re.sub(r"\s*```$", "", text)
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise ValueError("Model response does not contain a valid JSON object.")
        parsed = json.loads(text[start : end + 1])
        if not isinstance(parsed, dict):
            raise ValueError("Parsed diagnosis payload must be a JSON object.")
        return parsed

    def verify(
        self,
        raw_content: str,
        *,
        retrieved_whitelist: Iterable[str],
    ) -> GateVerificationResult:
        """Validate schema, check citation whitelist difference, and scrub secrets."""
        whitelist = {str(eid) for eid in retrieved_whitelist}
        try:
            raw_obj = self._extract_json_payload(raw_content)
            had_secrets = OutboundScrubber.contains_secret(json.dumps(raw_obj, ensure_ascii=False))
            scrubbed_obj = OutboundScrubber.scrub_obj(raw_obj)
            parsed = DiagnosisOutput.model_validate(scrubbed_obj)
        except (ValueError, ValidationError, json.JSONDecodeError) as exc:
            return GateVerificationResult(
                passed=False,
                failure_reason=f"Invalid structured diagnosis output: {exc}",
            )

        all_text = _collect_all_text(parsed)
        inline_citations = extract_citation_ids(all_text)
        declared_citations = {str(cid) for cid in parsed.cited_evidence_ids}
        all_cited = inline_citations | declared_citations
        whitelist_upper = {eid.upper() for eid in whitelist}
        loose_mentions = extract_loose_evidence_ids(all_text)
        fabricated = sorted(
            (all_cited - whitelist)
            | {eid for eid in loose_mentions if eid not in whitelist_upper}
        )

        if fabricated:
            return GateVerificationResult(
                passed=False,
                cited_ids=sorted(all_cited),
                fabricated_ids=fabricated,
                secrets_redacted=had_secrets,
                failure_reason=f"Fabricated citation IDs not in turn whitelist: {', '.join(fabricated)}",
            )

        # AUD-12: Reject non-refusal diagnoses that omit all citations when evidence was retrieved
        if not parsed.refusal and whitelist and not all_cited:
            return GateVerificationResult(
                passed=False,
                cited_ids=[],
                fabricated_ids=[],
                secrets_redacted=had_secrets,
                failure_reason="Non-refusal diagnosis omitted all evidence citations despite retrieved evidence.",
            )

        normalized = parsed.model_copy(
            update={"cited_evidence_ids": sorted(all_cited)}
        )
        return GateVerificationResult(
            passed=True,
            diagnosis=normalized,
            cited_ids=sorted(all_cited),
            fabricated_ids=[],
            secrets_redacted=had_secrets,
            failure_reason=None,
        )


def build_degraded_diagnosis(
    *,
    reason: str,
    language: str,
    telemetry_summaries: list[TelemetrySummary],
    log_results: list[LogSearchResult],
    runbook_chunks: list[RunbookChunk],
    injection_detected: bool = False,
) -> DiagnosisOutput:
    """Build an honest deterministic fallback diagnosis strictly grounded in retrieved data."""
    timeline: list[str] = []
    evidence_ids: set[str] = set()

    for summary in telemetry_summaries:
        top_refs = [f"[{f.flow_id}]" for f in summary.top_talkers[:3]]
        evidence_ids.update(f.flow_id for f in summary.top_talkers[:3])
        ref_str = f" ({' '.join(top_refs)})" if top_refs else ""
        timeline.append(f"Telemetry: {OutboundScrubber.scrub_text(summary.summary_text)}{ref_str}")

    for lr in log_results:
        for tpl in lr.templates[:3]:
            evidence_ids.add(tpl.sample_log_id)
            timeline.append(
                f"Syslog template x{tpl.count} [{tpl.sample_log_id}]: "
                f"{OutboundScrubber.scrub_text(tpl.pattern)}"
            )
        for rec in lr.records[:3]:
            evidence_ids.add(rec.log_id)

    recommended: list[str] = []
    for chunk in runbook_chunks[:3]:
        evidence_ids.add(chunk.chunk_id)
        recommended.append(
            f"Review SOP [{chunk.chunk_id}] {chunk.doc_title} — {chunk.section_header}"
        )

    if not recommended:
        if language == "ja":
            recommended.append("該当する権限内のSOPは見つかりませんでした。生のテレメトリとログを確認してください。")
        elif language == "en":
            recommended.append("No authorized runbook chunks matched; inspect raw telemetry and logs directly.")
        else:
            recommended.append("目前權限內無命中之維運手冊，請直接檢視原始遙測統計與日誌明細。")

    if language == "ja":
        summary_msg = f"AI要約は確定的エビデンスモードへ安全に縮退しました（理由: {reason}）。取得済みの実測データのみを表示しています。"
        root_cause_msg = "AIモデルの応答検証が完了できなかったため推測を停止し、確定的な統計と一次エビデンスのみを提示します。"
    elif language == "en":
        summary_msg = (
            f"Degraded cleanly to deterministic evidence mode ({reason}). "
            "Showing verified telemetry statistics, log templates, and authorized SOP excerpts only."
        )
        root_cause_msg = (
            "LLM synthesis was bypassed to prevent unverified claims; review the grounded evidence timeline below."
        )
    else:
        summary_msg = (
            f"已安全切換為確定性證據模式（原因：{reason}）。"
            "以下僅呈現資料庫實測異常統計、Drain 日誌範本與已授權手冊切片，絕不輸出未經核實的推論。"
        )
        root_cause_msg = "AI 摘要未通過安全／逾時門禁，系統已誠實降級並保留完整原始證據供人工判讀。"

    return DiagnosisOutput(
        summary=OutboundScrubber.scrub_text(summary_msg),
        root_cause=OutboundScrubber.scrub_text(root_cause_msg),
        timeline=timeline[:8],
        ruled_out_hypotheses=[],
        recommended_actions=recommended,
        cited_evidence_ids=sorted(evidence_ids),
        refusal=False,
        injection_detected=injection_detected,
        confidence="degraded",
    )
