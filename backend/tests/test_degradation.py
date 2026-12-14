"""Tests for graceful degradation on timeout/outage, semaphore backpressure, and RT-10 cloud scrubbing."""
from __future__ import annotations

import asyncio
import json
from typing import Any, Literal

import httpx
import pytest

from sentinel_ops.adapters.seed_data import TENANT_ALPHA, seed_environment
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.domain.errors import ValidationFailedError
from sentinel_ops.domain.models import AuthContext, Role
from sentinel_ops.ports.model_provider import ModelMessage, ModelRequest, ModelResponse, ToolCallRequest
from sentinel_ops.services.capability_tools import CapabilityToolExecutor
from sentinel_ops.services.model_gateway import (
    ModelGateway,
    ModelUnavailableError,
    OpenAICompatibleProvider,
)
from sentinel_ops.services.orchestrator import InvestigationOrchestrator, InvestigationRequest


def _sec() -> AuthContext:
    return AuthContext(
        user_id="sec-admin-deg",
        tenant_id=TENANT_ALPHA,
        roles=frozenset({Role.SEC_ADMIN, Role.L1_OPS}),
    )


class _SlowTimeoutProvider:
    """Simulates a stalled Ollama/vLLM GPU container exceeding inference deadline."""

    def __init__(self, delay_seconds: float = 0.25) -> None:
        self._delay = delay_seconds

    @property
    def mode(self) -> Literal["local"]:
        return "local"

    @property
    def model_id(self) -> str:
        return "stalled-local-qwen"

    async def generate(self, request: ModelRequest) -> ModelResponse:
        await asyncio.sleep(self._delay)
        return ModelResponse(content="{}", model_id=self.model_id, llm_mode="local")


class _OfflineProvider:
    @property
    def mode(self) -> Literal["local"]:
        return "local"

    @property
    def model_id(self) -> str:
        return "offline-ollama"

    async def generate(self, request: ModelRequest) -> ModelResponse:
        raise ModelUnavailableError("Connection refused to http://localhost:11434")


class _CapturingCloudProvider:
    """Captures every outbound request payload sent to cloud LLM to prove RT-10 scrubbing."""

    def __init__(self) -> None:
        self.captured_requests: list[ModelRequest] = []

    @property
    def mode(self) -> Literal["cloud"]:
        return "cloud"

    @property
    def model_id(self) -> str:
        return "gpt-4.1-mini-test"

    async def generate(self, request: ModelRequest) -> ModelResponse:
        self.captured_requests.append(request)
        if not any(m.role == "tool" for m in request.messages) and request.tools:
            return ModelResponse(
                tool_calls=[
                    ToolCallRequest(
                        call_id="kb1",
                        tool_name="search_runbook_docs",
                        arguments={"query": "CANARY_SEC_TOKEN_9941 Break-Glass ERR_SSH_AUTH_4012", "top_k": 5},
                    )
                ],
                model_id=self.model_id,
                llm_mode="cloud",
            )
        tool_out = json.loads([m for m in request.messages if m.role == "tool"][0].content)
        ev = tool_out.get("evidence_ids") or []
        cite = f"[{ev[0]}]" if ev else ""
        return ModelResponse(
            content=json.dumps(
                {
                    "summary": f"Cloud diagnosis complete {cite}.",
                    "root_cause": f"Based on non-confidential SOP {cite}.",
                    "cited_evidence_ids": ev[:1],
                }
            ),
            model_id=self.model_id,
            llm_mode="cloud",
        )


@pytest.mark.asyncio
async def test_llm_timeout_graceful_fallback() -> None:
    """Blueprint 4 #6: Stalled LLM degrades cleanly to deterministic evidence with 0 crashes."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        tools = CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state)
        gateway = ModelGateway(
            initial_mode="local",
            inference_timeout_seconds=0.05,
            local_provider=_SlowTimeoutProvider(delay_seconds=0.25),
        )
        orch = InvestigationOrchestrator(tool_executor=tools, model_gateway=gateway, state_store=state)

        outcome = await orch.investigate(
            _sec(),
            InvestigationRequest(question="bastion-gw-01 異常外傳排查", incident_id="INC-SSH-001"),
        )
        assert outcome.mode == "degraded_deterministic"
        assert outcome.gate_status == "degraded_model_unavailable"
        assert outcome.diagnosis.confidence == "degraded"
        # Deterministic fallback still fetched telemetry + logs + SOPs!
        assert len(outcome.tool_trace) == 3
        assert len(outcome.retrieved_evidence_ids) >= 3
        assert (await state.verify_audit_chain(_sec())).chain_valid is True
    finally:
        telemetry.close()
        state.close()


@pytest.mark.asyncio
async def test_llm_connection_error_and_semaphore_queue_backpressure() -> None:
    """Offline model and saturated semaphore queue both degrade cleanly without 500s."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        tools = CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state)

        # 1. Connection refused
        offline_gw = ModelGateway(initial_mode="local", local_provider=_OfflineProvider())
        orch_off = InvestigationOrchestrator(tool_executor=tools, model_gateway=offline_gw, state_store=state)
        res_off = await orch_off.investigate(
            _sec(),
            InvestigationRequest(question="core-sw-02 掉包", incident_id="INC-SW-002"),
        )
        assert res_off.mode == "degraded_deterministic"
        assert res_off.gate_status == "degraded_model_unavailable"

        # 2. Saturated concurrency semaphore (limit=1, queue timeout=0.04s)
        slow_gw = ModelGateway(
            initial_mode="local",
            concurrency_limit=1,
            queue_acquire_timeout_seconds=0.04,
            inference_timeout_seconds=0.4,
            local_provider=_SlowTimeoutProvider(delay_seconds=0.15),
        )
        orch_sat = InvestigationOrchestrator(tool_executor=tools, model_gateway=slow_gw, state_store=state)
        out1, out2 = await asyncio.gather(
            orch_sat.investigate(_sec(), InvestigationRequest(question="查 bastion-gw-01", host_id="bastion-gw-01")),
            orch_sat.investigate(_sec(), InvestigationRequest(question="查 core-sw-02", host_id="core-sw-02")),
        )
        assert out1.mode == "degraded_deterministic"
        assert out2.mode == "degraded_deterministic"
    finally:
        telemetry.close()
        state.close()


@pytest.mark.asyncio
async def test_cloud_gateway_never_sends_unredacted_secrets() -> None:
    """RT-10: Cloud egress fails closed by default; when enabled, scrubs secrets and excludes on-prem SOPs."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)

        # Default ALLOW_CLOUD_EGRESS=false MUST hard-block cloud mode
        with pytest.raises(ValidationFailedError):
            ModelGateway(initial_mode="cloud", allow_cloud_egress=False)

        locked_gw = ModelGateway(initial_mode="replay", allow_cloud_egress=False)
        with pytest.raises(ValidationFailedError):
            locked_gw.set_mode("cloud")

        # When explicitly allowed, OutboundScrubber strips secrets BEFORE provider sees them,
        # AND confidential_on_prem_only SOPs (CANARY_SEC_TOKEN_9941) are excluded even for SEC_ADMIN!
        capturer = _CapturingCloudProvider()
        cloud_gw = ModelGateway(
            initial_mode="cloud",
            allow_cloud_egress=True,
            cloud_provider=capturer,
        )
        tools = CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state)
        orch = InvestigationOrchestrator(tool_executor=tools, model_gateway=cloud_gw, state_store=state)

        dirty_question = (
            "排查 ERR_SSH_AUTH_4012 與 Break-Glass，"
            "附註 password=ProdRootPassword123! api_key=sk-live-secret98765432109876 "
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig "
            "dsn=postgresql://sentinel:MegaSecretDbPw@10.0.0.5:5432/ops"
        )
        outcome = await orch.investigate(_sec(), InvestigationRequest(question=dirty_question))
        assert outcome.mode == "cloud"
        assert len(capturer.captured_requests) == 2

        for req in capturer.captured_requests:
            wire_dump = "\n".join(m.content for m in req.messages)
            assert "ProdRootPassword123" not in wire_dump
            assert "sk-live-secret98765432109876" not in wire_dump
            assert "eyJhbGciOiJIUzI1NiJ9" not in wire_dump
            assert "MegaSecretDbPw" not in wire_dump
            assert "CANARY_SEC_TOKEN_9941" not in wire_dump
            assert "[REDACTED]" in wire_dump
    finally:
        telemetry.close()
        state.close()


@pytest.mark.asyncio
async def test_local_provider_reasoning_effort_and_400_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Local thinking models receive reasoning_effort; servers returning HTTP 400 fallback transparently."""
    seen_payloads: list[dict[str, Any]] = []

    async def fake_post(self: httpx.AsyncClient, url: str, **kwargs: Any) -> httpx.Response:
        body = kwargs["json"]
        seen_payloads.append(body)
        if "reasoning_effort" in body:
            return httpx.Response(
                400,
                request=httpx.Request("POST", url),
                json={"error": {"message": "unknown field reasoning_effort"}},
            )
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={"choices": [{"message": {"content": '{"ok": true}'}}]},
        )

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    provider = OpenAICompatibleProvider(
        mode="local",
        base_url="http://127.0.0.1:11434/v1",
        model_id="qwen3.8:27b-16k",
        reasoning_effort="none",
    )
    resp = await provider.generate(
        ModelRequest(messages=[ModelMessage(role="user", content="hello")], response_format_json=True)
    )
    assert resp.content == '{"ok": true}'
    assert len(seen_payloads) == 2
    assert seen_payloads[0]["reasoning_effort"] == "none"
    assert "reasoning_effort" not in seen_payloads[1]
