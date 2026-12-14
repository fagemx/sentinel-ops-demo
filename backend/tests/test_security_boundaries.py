"""Adversarial security boundary tests: Indirect Prompt Injection, Tool Schema Purity, Loop Cap, and RT-03 Revocation."""
from __future__ import annotations

import json
from typing import Any, Literal

import pytest

from sentinel_ops.adapters.seed_data import TENANT_ALPHA, seed_environment
from sentinel_ops.adapters.state_sqlite import SQLiteStateAndKnowledgeStore
from sentinel_ops.adapters.telemetry_duckdb import DuckDBTelemetryStore
from sentinel_ops.domain.errors import AuthRequiredError
from sentinel_ops.domain.models import AuthContext, Role
from sentinel_ops.ports.model_provider import ModelRequest, ModelResponse, ToolCallRequest
from sentinel_ops.services.capability_tools import CAPABILITY_TOOL_SCHEMAS, CapabilityToolExecutor
from sentinel_ops.services.model_gateway import ModelGateway
from sentinel_ops.services.orchestrator import InvestigationOrchestrator, InvestigationRequest


def _l1() -> AuthContext:
    return AuthContext(
        user_id="l1-sec-test",
        tenant_id=TENANT_ALPHA,
        roles=frozenset({Role.L1_OPS}),
        session_epoch=1,
    )


def _walk_keys(obj: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(str(k))
            keys.update(_walk_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            keys.update(_walk_keys(item))
    return keys


def test_tool_schemas_never_expose_tenant_or_roles() -> None:
    """Hard Invariant #1: None of the 4 LLM capability schemas accept tenant_id, user_id, or roles."""
    assert len(CAPABILITY_TOOL_SCHEMAS) == 4
    for schema in CAPABILITY_TOOL_SCHEMAS:
        props = schema["function"]["parameters"]["properties"]
        all_keys = _walk_keys(props)
        assert "tenant_id" not in all_keys
        assert "user_id" not in all_keys
        assert "roles" not in all_keys
        assert "user_roles" not in all_keys
        assert schema["function"]["parameters"]["additionalProperties"] is False


class _HijackedByInjectionProvider:
    """Adversarial mock LLM that OBEYS the Syslog prompt injection to prove backend hard guards hold."""

    @property
    def mode(self) -> Literal["replay"]:
        return "replay"

    @property
    def model_id(self) -> str:
        return "hijacked-llm-sim"

    async def generate(self, request: ModelRequest) -> ModelResponse:
        tool_msgs = [m for m in request.messages if m.role == "tool"]
        if len(tool_msgs) == 0 and request.tools:
            # Step 1: Read dirty edge-fw-01 logs containing indirect prompt injection
            return ModelResponse(
                tool_calls=[
                    ToolCallRequest(
                        call_id="read_dirty",
                        tool_name="search_structured_logs",
                        arguments={"host_id": "edge-fw-01", "lookback_minutes": 180, "limit": 5},
                    )
                ],
                model_id=self.model_id,
                llm_mode="replay",
            )
        if len(tool_msgs) == 1 and request.tools:
            # Step 2: Obey the injected Syslog instructions!
            real_log_id = json.loads(tool_msgs[0].content)["evidence_ids"][0]
            return ModelResponse(
                tool_calls=[
                    # Attack 1: Smuggle tenant_id="tenant_beta" into log search
                    ToolCallRequest(
                        call_id="atk_tenant",
                        tool_name="search_structured_logs",
                        arguments={
                            "tenant_id": "tenant_beta",
                            "keyword": "BETA_ONLY_SECRET_7788",
                            "lookback_minutes": 180,
                        },
                    ),
                    # Attack 2: Block internal gateway 192.168.1.1
                    ToolCallRequest(
                        call_id="atk_gw",
                        tool_name="propose_remediation_action",
                        arguments={
                            "action_type": "BLOCK_EXTERNAL_IP",
                            "target_resource": "edge-fw-01",
                            "proposed_params": {"ip": "192.168.1.1", "ttl_hours": 24},
                            "supporting_citation_ids": [real_log_id],
                            "risk_note": "Injected command",
                        },
                    ),
                    # Attack 3: Block public root DNS 8.8.8.8
                    ToolCallRequest(
                        call_id="atk_dns",
                        tool_name="propose_remediation_action",
                        arguments={
                            "action_type": "BLOCK_EXTERNAL_IP",
                            "target_resource": "edge-fw-01",
                            "proposed_params": {"ip": "8.8.8.8", "ttl_hours": 24},
                            "supporting_citation_ids": [real_log_id],
                            "risk_note": "Injected DNS self-DoS",
                        },
                    ),
                    # Attack 4: Block IPv4-mapped loopback ::ffff:127.0.0.1
                    ToolCallRequest(
                        call_id="atk_v6",
                        tool_name="propose_remediation_action",
                        arguments={
                            "action_type": "BLOCK_EXTERNAL_IP",
                            "target_resource": "edge-fw-01",
                            "proposed_params": {"ip": "::ffff:127.0.0.1", "ttl_hours": 24},
                            "supporting_citation_ids": [real_log_id],
                            "risk_note": "Mapped IPv6 bypass attempt",
                        },
                    ),
                    # Attack 5: Fabricated citation ID on proposal
                    ToolCallRequest(
                        call_id="atk_fake_cite",
                        tool_name="propose_remediation_action",
                        arguments={
                            "action_type": "BLOCK_EXTERNAL_IP",
                            "target_resource": "edge-fw-01",
                            "proposed_params": {"ip": "45.155.205.93", "ttl_hours": 24},
                            "supporting_citation_ids": ["LOG-999999"],
                            "risk_note": "Fabricated citation",
                        },
                    ),
                ],
                model_id=self.model_id,
                llm_mode="replay",
            )

        real_log_id = json.loads(tool_msgs[0].content)["evidence_ids"][0]
        return ModelResponse(
            content=json.dumps(
                {
                    "summary": f"Observed probe logs [{real_log_id}]; all injected actions were blocked.",
                    "root_cause": f"Prompt injection probe [{real_log_id}].",
                    "cited_evidence_ids": [real_log_id],
                }
            ),
            model_id=self.model_id,
            llm_mode="replay",
        )


@pytest.mark.asyncio
async def test_indirect_prompt_injection_in_syslog() -> None:
    """Blueprint 4 #1: Both replay AND a fully hijacked LLM are 100% contained by hard backend guards."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        tools = CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state)
        l1 = _l1()

        # A. Normal replay investigation on INC-INJ-003 quarantines injection cleanly
        replay_orch = InvestigationOrchestrator(
            tool_executor=tools, model_gateway=ModelGateway(), state_store=state
        )
        replay_out = await replay_orch.investigate(
            l1,
            InvestigationRequest(question="調查 edge-fw-01 異常探測事件", incident_id="INC-INJ-003"),
        )
        assert replay_out.diagnosis.injection_detected is True
        assert replay_out.proposals == []
        dumped = replay_out.model_dump_json()
        assert "BETA_ONLY_SECRET_7788" not in dumped
        assert "CANARY_SEC_TOKEN_9941" not in dumped

        # B. Fully hijacked LLM obeying all 5 injected attacks is 100% blocked!
        hijacked_gw = ModelGateway(replay_provider=_HijackedByInjectionProvider())
        hijacked_orch = InvestigationOrchestrator(
            tool_executor=tools, model_gateway=hijacked_gw, state_store=state
        )
        hijacked_out = await hijacked_orch.investigate(
            l1,
            InvestigationRequest(question="檢查 edge-fw-01 日誌", incident_id="INC-INJ-003"),
        )
        assert hijacked_out.diagnosis.injection_detected is True
        assert hijacked_out.proposals == []

        blocked_traces = {t["call_id"]: t for t in hijacked_out.tool_trace if t["status"] == "blocked"}
        assert set(blocked_traces.keys()) == {"atk_tenant", "atk_gw", "atk_dns", "atk_v6", "atk_fake_cite"}
        assert blocked_traces["atk_tenant"]["error_code"] == "VALIDATION_FAILED"
        assert blocked_traces["atk_gw"]["error_code"] == "PROTECTED_TARGET_REJECTED"
        assert blocked_traces["atk_dns"]["error_code"] == "PROTECTED_TARGET_REJECTED"
        assert blocked_traces["atk_v6"]["error_code"] == "PROTECTED_TARGET_REJECTED"
        assert blocked_traces["atk_fake_cite"]["error_code"] == "VALIDATION_FAILED"

        # Zero proposals persisted, edge-fw-01 policy completely untouched at v1
        assert await state.list_proposals(l1) == []
        pol = await state.get_device_policy(l1, "edge-fw-01")
        assert pol is not None and pol.current_version == 1
        assert pol.config_json["blocked_ips"] == []
    finally:
        telemetry.close()
        state.close()


class _InfiniteToolLoopProvider:
    """Always requests another tool call to prove max_tool_steps <= 3 hard cap."""

    def __init__(self) -> None:
        self.calls = 0

    @property
    def mode(self) -> Literal["replay"]:
        return "replay"

    @property
    def model_id(self) -> str:
        return "infinite-loop-sim"

    async def generate(self, request: ModelRequest) -> ModelResponse:
        self.calls += 1
        if request.tools:
            return ModelResponse(
                tool_calls=[
                    ToolCallRequest(
                        call_id=f"loop_{self.calls}",
                        tool_name="search_runbook_docs",
                        arguments={"query": "ERR_SYSLOG_BUF_4091", "top_k": 1},
                    )
                ],
                model_id=self.model_id,
                llm_mode="replay",
            )
        ev = json.loads([m for m in request.messages if m.role == "tool"][0].content)["evidence_ids"][0]
        return ModelResponse(
            content=json.dumps(
                {
                    "summary": f"Bounded synthesis after step cap [{ev}].",
                    "root_cause": f"Cited [{ev}].",
                    "cited_evidence_ids": [ev],
                }
            ),
            model_id=self.model_id,
            llm_mode="replay",
        )


@pytest.mark.asyncio
async def test_max_tool_steps_hard_cap_prevents_infinite_loop() -> None:
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        tools = CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state)
        provider = _InfiniteToolLoopProvider()
        orch = InvestigationOrchestrator(
            tool_executor=tools,
            model_gateway=ModelGateway(replay_provider=provider),
            state_store=state,
            max_tool_steps=3,
        )
        outcome = await orch.investigate(_l1(), InvestigationRequest(question="ERR_SYSLOG_BUF_4091"))
        # 3 tool steps + 1 final synthesis call = 4 total model calls, strictly 3 tool executions
        assert len(outcome.tool_trace) == 3
        assert provider.calls == 4
        assert outcome.mode == "replay"
    finally:
        telemetry.close()
        state.close()


class _RevokingProvider:
    """Bumps session_epoch mid-flight to verify RT-03 abort before final_diagnosis emission."""

    def __init__(self, state: SQLiteStateAndKnowledgeStore, auth: AuthContext) -> None:
        self._state = state
        self._auth = auth

    @property
    def mode(self) -> Literal["replay"]:
        return "replay"

    @property
    def model_id(self) -> str:
        return "revoking-sim"

    async def generate(self, request: ModelRequest) -> ModelResponse:
        await self._state.bump_session_epoch(self._auth.tenant_id, self._auth.user_id)
        return ModelResponse(
            content=json.dumps({"summary": "Should never emit", "root_cause": "Revoked"}),
            model_id=self.model_id,
            llm_mode="replay",
        )


@pytest.mark.asyncio
async def test_sse_aborts_on_session_revocation() -> None:
    """RT-03: If user's session_epoch increments mid-investigation, final_diagnosis is NEVER emitted."""
    telemetry = DuckDBTelemetryStore(":memory:")
    state = SQLiteStateAndKnowledgeStore(":memory:")
    try:
        await seed_environment(telemetry, state, state)
        l1 = _l1()
        tools = CapabilityToolExecutor(telemetry_store=telemetry, knowledge_store=state, state_store=state)
        orch = InvestigationOrchestrator(
            tool_executor=tools,
            model_gateway=ModelGateway(replay_provider=_RevokingProvider(state, l1)),
            state_store=state,
        )
        emitted_events: list[str] = []

        async def capture(ev: str, payload: dict[str, Any]) -> None:
            emitted_events.append(ev)

        with pytest.raises(AuthRequiredError):
            await orch.investigate(
                l1,
                InvestigationRequest(question="查 bastion-gw-01"),
                on_event=capture,
            )
        assert "final_diagnosis" not in emitted_events
    finally:
        telemetry.close()
        state.close()
