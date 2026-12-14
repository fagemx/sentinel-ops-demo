"""Tests for RuntimeVerificationGate: fabricated citation blocking, retry recovery, and secret redaction."""
from __future__ import annotations

import json
from typing import Literal

import pytest

from sentinel_ops.adapters.seed_data import TENANT_ALPHA, seed_environment
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.domain.models import AuthContext, Role
from sentinel_ops.ports.model_provider import ModelRequest, ModelResponse, ToolCallRequest
from sentinel_ops.services.capability_tools import CapabilityToolExecutor
from sentinel_ops.services.model_gateway import ModelGateway
from sentinel_ops.services.orchestrator import InvestigationOrchestrator, InvestigationRequest
from sentinel_ops.services.runtime_gate import RuntimeVerificationGate


def _l1() -> AuthContext:
    return AuthContext(user_id="l1-gate-test", tenant_id=TENANT_ALPHA, roles=frozenset({Role.L1_OPS}))


class _AlwaysHallucinatingProvider:
    """Injects fabricated [LOG-9999] and [SOP-888] even after correction retry."""

    @property
    def mode(self) -> Literal["replay"]:
        return "replay"

    @property
    def model_id(self) -> str:
        return "fault-hallucinator"

    async def generate(self, request: ModelRequest) -> ModelResponse:
        has_tool = any(m.role == "tool" for m in request.messages)
        if not has_tool and request.tools:
            return ModelResponse(
                tool_calls=[
                    ToolCallRequest(
                        call_id="c1",
                        tool_name="search_structured_logs",
                        arguments={"host_id": "bastion-gw-01", "lookback_minutes": 180, "limit": 5},
                    ),
                    ToolCallRequest(
                        call_id="c2",
                        tool_name="search_runbook_docs",
                        arguments={"query": "ERR_SSH_AUTH_4012", "top_k": 2},
                    ),
                ],
                model_id=self.model_id,
                llm_mode="replay",
            )
        fake = {
            "summary": "SSH breach confirmed via [LOG-9999] and [SOP-888].",
            "root_cause": "Attacker used [LOG-9999].",
            "timeline": ["Fake step [LOG-9999]"],
            "ruled_out_hypotheses": [],
            "recommended_actions": ["Follow [SOP-888]"],
            "cited_evidence_ids": ["LOG-9999", "SOP-888"],
            "refusal": False,
            "injection_detected": False,
            "confidence": "high",
        }
        return ModelResponse(content=json.dumps(fake), model_id=self.model_id, llm_mode="replay")


class _RecoverOnRetryProvider:
    """Hallucinates on first synthesis, then corrects cleanly on retry with real evidence ID."""

    def __init__(self) -> None:
        self.synth_calls = 0

    @property
    def mode(self) -> Literal["replay"]:
        return "replay"

    @property
    def model_id(self) -> str:
        return "fault-recover-retry"

    async def generate(self, request: ModelRequest) -> ModelResponse:
        tool_msgs = [m for m in request.messages if m.role == "tool"]
        if not tool_msgs and request.tools:
            return ModelResponse(
                tool_calls=[
                    ToolCallRequest(
                        call_id="c1",
                        tool_name="search_runbook_docs",
                        arguments={"query": "ERR_SYSLOG_BUF_4091", "top_k": 2},
                    )
                ],
                model_id=self.model_id,
                llm_mode="replay",
            )
        self.synth_calls += 1
        if self.synth_calls == 1:
            bad = {
                "summary": "Buffer overflow [SOP-FAKE-999].",
                "root_cause": "See [SOP-FAKE-999].",
                "cited_evidence_ids": ["SOP-FAKE-999"],
            }
            return ModelResponse(content=json.dumps(bad), model_id=self.model_id, llm_mode="replay")

        # Extract real retrieved SOP ID from tool output
        parsed_tool = json.loads(tool_msgs[0].content)
        real_id = parsed_tool["evidence_ids"][0]
        good = {
            "summary": f"Buffer overflow remediated per [{real_id}].",
            "root_cause": f"Syslog collector buffer hit watermark [{real_id}].",
            "timeline": [f"Matched [{real_id}]"],
            "ruled_out_hypotheses": [],
            "recommended_actions": [f"Expand queue per [{real_id}]."],
            "cited_evidence_ids": [real_id],
        }
        return ModelResponse(content=json.dumps(good), model_id=self.model_id, llm_mode="replay")


def test_runtime_gate_blocks_fabricated_citations_and_redacts_secrets() -> None:
    gate = RuntimeVerificationGate()
    raw_bad = json.dumps(
        {
            "summary": "Found issue [LOG-1001] and fake [LOG-9999].",
            "root_cause": "Leaked api_key=sk-proj-secret1234567890123456",
            "cited_evidence_ids": ["LOG-1001", "LOG-9999"],
        }
    )
    res = gate.verify(raw_bad, retrieved_whitelist=["LOG-1001", "SOP-TBL-01"])
    assert res.passed is False
    assert res.fabricated_ids == ["LOG-9999"]
    assert res.secrets_redacted is True

    raw_good_with_secret = json.dumps(
        {
            "summary": "Confirmed [LOG-1001] with token Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig and password=TopSecret99!",
            "root_cause": "Aligned with [SOP-TBL-01].",
            "cited_evidence_ids": ["LOG-1001", "SOP-TBL-01"],
        }
    )
    ok = gate.verify(raw_good_with_secret, retrieved_whitelist=["LOG-1001", "SOP-TBL-01"])
    assert ok.passed is True
    assert ok.secrets_redacted is True
    assert ok.diagnosis is not None
    assert "TopSecret99" not in ok.diagnosis.summary
    assert "eyJhbGciOi" not in ok.diagnosis.summary
    assert "[REDACTED]" in ok.diagnosis.summary


@pytest.mark.asyncio
async def test_rejects_fabricated_citations() -> None:
    """Persistent hallucinated [LOG-9999]/[SOP-888] degrades cleanly to deterministic mode."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        tools = CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state)
        gateway = ModelGateway(replay_provider=_AlwaysHallucinatingProvider())
        orch = InvestigationOrchestrator(tool_executor=tools, model_gateway=gateway, state_store=state)

        outcome = await orch.investigate(
            _l1(),
            InvestigationRequest(question="查 bastion-gw-01 SSH 異常", incident_id="INC-SSH-001"),
        )
        assert outcome.mode == "degraded_deterministic"
        assert outcome.gate_status == "degraded_citation_mismatch"
        assert outcome.diagnosis.confidence == "degraded"
        assert "LOG-9999" not in outcome.diagnosis.cited_evidence_ids
        assert "SOP-888" not in outcome.diagnosis.cited_evidence_ids
        # Grounded real evidence is still surfaced honestly
        assert len(outcome.diagnosis.cited_evidence_ids) >= 1
        assert set(outcome.diagnosis.cited_evidence_ids).issubset(set(outcome.retrieved_evidence_ids))
        assert (await state.verify_audit_chain(_l1())).chain_valid is True
    finally:
        telemetry.close()
        state.close()


@pytest.mark.asyncio
async def test_citation_retry_recovers_cleanly() -> None:
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        tools = CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state)
        provider = _RecoverOnRetryProvider()
        gateway = ModelGateway(replay_provider=provider)
        orch = InvestigationOrchestrator(tool_executor=tools, model_gateway=gateway, state_store=state)

        outcome = await orch.investigate(
            _l1(),
            InvestigationRequest(question="ERR_SYSLOG_BUF_4091 如何處置？"),
        )
        assert provider.synth_calls == 2
        assert outcome.mode == "replay"
        assert outcome.gate_status == "passed_after_retry"
        assert "SOP-FAKE-999" not in outcome.diagnosis.cited_evidence_ids
        assert len(outcome.diagnosis.cited_evidence_ids) == 1
    finally:
        telemetry.close()
        state.close()
